"""Точный вариант C++: исходные инструкции прошивки в одном asm-блоке.

Операторы C++ не задают число тактов, поэтому здесь инструкции сохраняются как
есть: функции и переходы названы метками, данные flash записаны байтами. Таблицу
векторов строит штатный crt из псевдонимов ``__vector_N``, а блок ложится сразу
после неё (секция ``.progmem.gcc*``), то есть по исходным адресам. Поэтому
байты программы при сборке те же, что в прошивке; это проверяется после
генерации (``verify_exact``). Дальше конца программы ld и crt дописывают
неиспользуемый код запуска и ``main``.

Переходы, таблицы ``switch``/конструкторов и копирование ``.data`` записаны
метками: там связь с адресом доказана. Остальные числа, которые могут быть
адресами (пара ``ldi``, слово в таблице), остаются числами, а то, на что они
могут указывать, закреплено директивой ``.org`` на прежнем месте. Правка кода,
сдвигающая такой адрес, не собирается вместо того, чтобы молча сломать прошивку.
"""
from __future__ import annotations

import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Set, Tuple

from core.analysis.avr_code_pointers import (
    Constant, application_end, call_targets, data_load_start, immediate_constants, prologue_returns,
    referenced_addresses,
)
from core.analysis.avr_hardware_defs import get_hardware_defs
from core.analysis.avr_jump_tables import Instruction, JumpTables, find_jump_tables, parse_instructions
from core.analysis.dataflow import parse_imm
from core.analysis.ir_program import IRProgram
from core.backends.avr_backend import _unsupported_mnemonics
from core.hex_utils import load_intel_hex
from core.mcu_profiles import get_mcu_profile

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_MAX_FIXUPS = 20
_RELATIVE = frozenset({"rjmp", "rcall"})
_ABSOLUTE = frozenset({"jmp", "call"})


def _is_branch(mnemonic: str) -> bool:
    return mnemonic.startswith("br") and mnemonic != "break"


@dataclass
class _Item:
    address: int
    size: int
    kind: str                    # insn | word | data
    mnemonic: str = ""
    operands: Tuple[str, ...] = ()
    target: Optional[int] = None  # цель перехода или словный указатель
    note: str = ""


@dataclass
class ExactResult:
    code: Optional[str]
    problems: List[str] = field(default_factory=list)
    end: int = 0                  # конец программы (без загрузчика)
    bootloader: Optional[int] = None  # начало загрузчика, не вошедшего в код
    anchors: int = 0              # сколько адресов закреплено .org
    verified: Optional[bool] = None
    verify_note: str = ""

    @property
    def ok(self) -> bool:
        return self.code is not None


class _Exact:
    def __init__(self, program: IRProgram, raw_asm: str):
        self.program = program
        profile = get_mcu_profile(program.mcu_type) or {}
        self.profile = profile
        self.flash = program.flash
        self.flash_size = int(profile.get("flash_size", 0))
        self.map_base = int(profile.get("flash_map_base", 0))
        self.hw = get_hardware_defs(program.mcu_type)
        self.insns = parse_instructions(raw_asm, program.mcu_type, program.f_cpu)
        self.bad_mnemonics = _unsupported_mnemonics(str(profile.get("avr_arch", "avr5")))
        vectors = sorted(int(a) for a in (profile.get("vectors") or {}))
        self.vector_size = vectors[1] if len(vectors) > 1 else 2
        self.table_end = (vectors[-1] + self.vector_size) if vectors else 0
        self.problems: List[str] = []
        self.force_bytes: Set[int] = set()

    # --- разбор ---------------------------------------------------------------

    def check_vectors(self) -> None:
        if not self.table_end or self.program.table_end != self.table_end:
            self.problems.append(
                "Прошивка не использует обычную таблицу векторов avr-gcc: точный вариант невозможен, "
                "соберите её из вкладки ASM."
            )
            return
        for address in range(0, self.table_end, self.vector_size):
            insn = self.insns.get(address)
            if insn is None or insn.mnemonic not in ("jmp", "rjmp") or insn.target is None:
                self.problems.append(f"В таблице векторов по адресу 0x{address:04X} нет перехода.")
                return

    # --- раскладка ------------------------------------------------------------

    def layout(self, end: int, data_load: Optional[int], tables: JumpTables) -> List[_Item]:
        records = self.program.records
        reset = self.program.reset_address
        code_end = max((a + int(r["size_bytes"]) for a, r in records.items()), default=reset)
        if self.map_base:
            # AVRxt: .rodata лежит сразу за кодом. Конец кода — цикл _exit (cli; rjmp .-2).
            if [self.flash.get(code_end + i) for i in range(4)] == [0xF8, 0x94, 0xFF, 0xCF]:
                code_end += 4
        elif data_load is not None and data_load >= code_end:
            code_end = data_load
        items: List[_Item] = []
        address = self.table_end
        while address < end:
            if address in tables.words and address + 2 <= end:
                items.append(_Item(address, 2, "word", target=tables.words[address], note="таблица переходов"))
                address += 2
                continue
            insn = self.insns.get(address)
            # До reset лежат PROGMEM и таблицы; код там — только трамплины jmp.
            is_code = insn is not None and (
                reset <= address < code_end
                or address < reset and insn.mnemonic == "jmp" and (insn.target or 0) >= reset
            )
            if (is_code and address + insn.size <= end and address not in self.force_bytes
                    and insn.mnemonic not in self.bad_mnemonics
                    and all(address + i in self.flash for i in range(insn.size))):
                items.append(_Item(address, insn.size, "insn", insn.mnemonic, insn.operands, insn.target))
                address += insn.size
                continue
            items.append(_Item(address, 1, "data"))
            address += 1
        return items

    # --- ссылки ---------------------------------------------------------------

    def symbolic_constants(
        self, constants: List[Constant], returns: Mapping[int, Constant], tables: JumpTables,
    ) -> Dict[int, Tuple[str, int]]:
        """Операнды, которые точно являются адресом кода: {инструкция: (вид, цель)}.

        Это начало таблицы ``switch`` в ``subi``/``sbci`` и адрес возврата из
        ``__prologue_saves__``.
        """
        references: Dict[int, Tuple[str, int]] = {}
        bases = {a for a in tables.words if a - 2 not in tables.words}
        for constant in constants:
            if (self.insns[constant.low_at].mnemonic == "subi" and constant.register == 30
                    and constant.value * 2 in bases):
                references[constant.low_at] = ("lo8n", constant.value * 2)
                references[constant.high_at] = ("hi8n", constant.value * 2)
        for target, constant in returns.items():
            references[constant.low_at] = ("lo8", target)
            references[constant.high_at] = ("hi8", target)
        return references

    def unexplained_jumps(self, items: List[_Item], returns: Mapping[int, Constant], tables: JumpTables) -> bool:
        """Есть ``ijmp``, не относящийся к таблице переходов или ``__prologue_saves__``."""
        explained = tables.covered_jumps()
        for constant in returns.values():
            address = self.insns[max(constant.low_at, constant.high_at) + 2].target
            while address in self.insns:
                if self.insns[address].mnemonic in ("ijmp", "eijmp"):
                    explained.add(address)
                    break
                address += self.insns[address].size
        return any(item.mnemonic in ("ijmp", "eijmp") and item.address not in explained for item in items)

    def pointer_words(self, items: List[_Item], functions: Set[int], data_load: Optional[int]) -> List[_Item]:
        """Таблицы адресов функций (vtable, массив функций) — словами с метками.

        В образе ``.data`` хватает двух адресов подряд; в PROGMEM, где лежат таблицы
        пинов, нужны три. Цели всегда закреплены, поэтому ошибка здесь не меняет байты.
        """
        data = {item.address for item in items if item.kind == "data"}
        value = {}
        for address in data:
            if address + 1 in data and address in self.flash and address + 1 in self.flash:
                target = (self.flash[address] | self.flash[address + 1] << 8) * 2
                if target in functions:
                    value[address] = target
        chosen: Dict[int, int] = {}
        for first in sorted(value):
            if first - 2 in value or first - 1 in chosen:
                continue
            run = [first]
            while run[-1] + 2 in value:
                run.append(run[-1] + 2)
            if len(run) >= (2 if data_load is not None and first >= data_load else 3):
                chosen.update((a, value[a]) for a in run)
        result: List[_Item] = []
        for item in items:
            previous = item.address - 1
            if item.kind == "data" and item.address in chosen and item.address not in self.force_bytes:
                result.append(_Item(item.address, 2, "word", target=chosen[item.address], note="адрес функции"))
            elif not (item.kind == "data" and previous in chosen and previous not in self.force_bytes):
                result.append(item)
        return result

    def constant_notes(
        self, constants: List[Constant], symbolic: Mapping[int, object], entries: Set[int], data: Set[int],
    ) -> Dict[int, str]:
        """Пометки у чисел, похожих на адрес регистра, функции или данных PROGMEM."""
        notes: Dict[int, str] = {}
        for constant in constants:
            if constant.low_at in symbolic or self.insns[constant.low_at].mnemonic != "ldi":
                continue
            register = self.hw.lookup_mem(constant.value) if self.hw and 0x20 <= constant.value < 0x200 else None
            if constant.use == "flash" and constant.value in data:
                notes[constant.low_at] = f"-> PROGMEM 0x{constant.value:04X}"
            elif self.map_base and constant.value - self.map_base in data:
                notes[constant.low_at] = f"-> данные flash 0x{constant.value - self.map_base:04X}"
            elif constant.use:
                continue
            elif register is not None:
                notes[constant.low_at] = f"= 0x{constant.value:02X} {register.name}?"
            elif constant.value * 2 in entries:
                notes[constant.low_at] = f"= адрес {self.name_of(constant.value * 2)}?"
        return notes

    # --- имена ----------------------------------------------------------------

    def name_of(self, address: int) -> str:
        function = self.program.functions.get(address)
        if function is not None and _IDENT_RE.match(function.name):
            return function.name
        return f"sub_{address:04x}"

    def register_comment(self, item: _Item) -> str:
        ops, info = item.operands, None
        if self.hw and ops:
            if item.mnemonic in ("in", "out", "sbi", "cbi", "sbis", "sbic"):
                io = parse_imm(ops[1] if item.mnemonic == "in" else ops[0])
                info = None if io is None else self.hw.lookup_io(io)
            elif item.mnemonic in ("lds", "sts") and len(ops) == 2:
                address = parse_imm(ops[1] if item.mnemonic == "lds" else ops[0])
                info = None if address is None else self.hw.lookup_mem(address)
        return info.name if info else ""


def _sanitize(text: str) -> str:
    """ASCII для комментария ``//``: без «\\» (склеил бы строки) и триграфов."""
    return "".join(c if 32 <= ord(c) < 127 and c not in "\\?" else "." for c in text)


def _bytes_line(flash: Mapping[int, int], start: int, count: int) -> Tuple[str, str]:
    values = [flash.get(start + i, 0xFF) for i in range(count)]
    text = ".byte " + ", ".join(f"0x{v:02X}" for v in values)
    ascii_view = _sanitize("".join(chr(v) for v in values))
    return text, f"{start:04X} \"{ascii_view}\""


def emit_exact_cpp(
    program: IRProgram, raw_asm: str, force_bytes: Optional[Set[int]] = None,
) -> ExactResult:
    """Точный вариант C++ или причины, по которым он невозможен."""
    exact = _Exact(program, raw_asm)
    exact.force_bytes = set(force_bytes or ())
    profile = exact.profile
    if str(profile.get("architecture", "")).lower() != "avr":
        return ExactResult(None, ["Точный вариант строится только для AVR."])
    if not exact.flash:
        return ExactResult(None, ["В ASM нет байтов инструкций: дизассемблируйте прошивку в IDE."])
    exact.check_vectors()
    if exact.problems:
        return ExactResult(None, exact.problems)
    end, bootloader = application_end(exact.flash, program.records, exact.flash_size)
    if any(a >= end for a in program.records):
        return ExactResult(None, ["Код программы выходит за её конец: разбор листинга неполон."])

    reset = program.reset_address
    tables = find_jump_tables(exact.insns, exact.flash)
    data_load, parts = data_load_start(exact.insns, exact.table_end, exact.flash_size)
    load_refs = {a: f"{kind}(fw_data_load)" for a, kind in parts.items()}
    items = exact.layout(end, data_load, tables)
    code = {item.address: exact.insns[item.address] for item in items if item.kind == "insn"}
    constants = immediate_constants(code)
    returns = prologue_returns(code, constants)
    references = exact.symbolic_constants(constants, returns, tables)
    reachable = {a: int(r["size_bytes"]) for a, r in program.records.items()}
    referenced = referenced_addresses(
        code, {a: v for a, v in exact.flash.items() if a < end}, reachable, exact.table_end, reset,
        symbolic=set(load_refs) | set(references),
        computed_jumps=exact.unexplained_jumps(items, returns, tables),
        map_base=exact.map_base, symbolic_words=tables.words,
    )
    entries = set(program.functions) | call_targets(code) | referenced.functions
    entries = {a for a in entries if a >= exact.table_end and a in code}
    items = exact.pointer_words(items, referenced.functions, data_load)
    notes = exact.constant_notes(constants, references, entries, referenced.data)

    starts = {item.address for item in items}
    trampolines = sorted(a for a in code if a < reset)
    # Трамплины — сплошной блок jmp: хватает закрепить его начало.
    anchors = (referenced.functions - set(trampolines)) | referenced.data | {reset} | set(trampolines[:1])
    anchors = {a for a in anchors if a in starts and a > exact.table_end}
    labels: Dict[int, str] = {}

    def reference(target: Optional[int]) -> Optional[str]:
        """Метка на начало строки блока; None — ссылаться на неё нельзя."""
        if target is None or target not in starts:
            return None
        if target not in labels:
            labels[target] = f"fw_{exact.name_of(target)}" if target in entries else f"fw_L_{target:04X}"
        return labels[target]

    for entry in sorted(entries):
        reference(entry)
    vector_aliases = []
    for address in range(0, exact.table_end, exact.vector_size):
        target = exact.insns[address].target
        number = address // exact.vector_size
        symbol = "__init" if number == 0 else f"__vector_{number}"
        vector_aliases.append((symbol, reference(target) or f"0x{target:04X}"))
    if data_load is not None and (data_load in starts or data_load == end):
        labels.setdefault(data_load, "fw_data_load")
    else:
        load_refs = {}

    text_of: Dict[int, str] = {}
    for item in items:
        if item.kind == "word":
            label = reference(item.target)
            text_of[item.address] = (f".word pm({label})" if label
                                     else f".word 0x{(item.target or 0) // 2:04X}")
            continue
        if item.kind != "insn":
            continue
        mnemonic, ops = item.mnemonic, list(item.operands)
        if mnemonic in _ABSOLUTE or mnemonic in _RELATIVE or _is_branch(mnemonic):
            label = reference(item.target)
            if label is not None:
                ops = [*ops[:-1], label] if mnemonic in ("brbs", "brbc") else [label]
            elif mnemonic in _ABSOLUTE and item.target is not None:
                ops = [f"0x{item.target:04X}"]
        if item.address in load_refs:
            ops = [ops[0], load_refs[item.address]]
        if item.address in references:
            kind, target = references[item.address]
            label = reference(target)
            if label is not None:
                ops = [ops[0], f"pm_{kind[:-1]}(-({label}))" if kind.endswith("n") else f"pm_{kind}({label})"]
        text_of[item.address] = f"{mnemonic} {', '.join(ops)}".strip()

    # Текст блока.
    body: List[str] = []

    def emit(text: str, comment: str = "") -> None:
        line = f'  "{text}\\n"'
        body.append(line if not comment else f"{line:<44} // {comment}")

    callers = {
        entry: ", ".join(program.functions[c].name for c in sorted(function.callers))
        for entry, function in program.functions.items()
    }
    new_code_at = data_load if data_load is not None and data_load in labels else end
    index = 0
    while index < len(items):
        item = items[index]
        if item.address == new_code_at:
            body.append("  // ===== Новый код добавляйте здесь и переходите на него из нужного места =====")
        if item.address in entries:
            who = callers.get(item.address)
            suffix = f", вызывается из: {who}" if who else ""
            if item.address in referenced.functions:
                suffix += ", адрес может использоваться как данные"
            body.append(f"  // ----- {exact.name_of(item.address)} @ 0x{item.address:04X}{suffix} -----")
        if item.address in anchors:
            emit(f".org 0x{item.address - exact.table_end:04X}, 0", f"закреплено по адресу 0x{item.address:04X}")
        if item.address in labels:
            emit(f"{labels[item.address]}:")
        if item.kind == "data":
            count = 1
            while (count < 12 and index + count < len(items) and items[index + count].kind == "data"
                   and items[index + count].address not in labels
                   and items[index + count].address not in anchors
                   and items[index + count].address != new_code_at):
                count += 1
            text, comment = _bytes_line(exact.flash, item.address, count)
            emit("  " + text, comment)
            index += count
            continue
        note = item.note or notes.get(item.address, "")
        register = exact.register_comment(item) if item.kind == "insn" else ""
        comment = " ".join(filter(None, (f"{item.address:04X}", register, note)))
        emit("  " + text_of[item.address], comment)
        index += 1
    if new_code_at == end:
        body.append("  // ===== Новый код добавляйте здесь и переходите на него из нужного места =====")
    if labels.get(end) == "fw_data_load":
        emit("fw_data_load:")

    boot_note = []
    if bootloader is not None:
        boot_note = [
            f"// Загрузчик с адреса 0x{bootloader:05X} в код не включён. При прошивке через него он",
            "// остаётся на плате; программатор ISP стирает всю flash, и его надо записать заново.",
        ]
    handlers = ", ".join(v.name for v in program.vectors if v.handler is not None) or "нет"
    lines = [
        "// C++ из IR, точный вариант: исходные инструкции прошивки, тайминги те же.",
        f"// MCU {program.mcu_type} · F_CPU {program.f_cpu} Гц · программа 0x0000..0x{end - 1:04X}"
        f" · прерывания: {handlers}",
        "// Таблицу векторов строит crt из псевдонимов ниже; блок ложится сразу после неё,",
        "// по исходным адресам, поэтому байты программы при сборке те же, что в прошивке.",
        "// За концом программы компоновщик дописывает неиспользуемый код запуска и main.",
        "// Переходы, таблицы switch и копирование .data записаны метками. Другие числа,",
        "// похожие на адреса, оставлены числами, а то, на что они могут указывать,",
        "// закреплено .org. Замена инструкций без роста размера безопасна. Если правка",
        "// не помещается («attempt to move .org backwards»), добавьте код в конце блока",
        "// и перейдите на него (rjmp/jmp). Удаляя .org, проверьте числа с пометкой «?».",
        "// Собирайте для того же МК кнопкой сборки IDE.",
        *boot_note,
        "",
        "__asm__(",
        '  ".pushsection .progmem.gcc_fw,\\"ax\\",@progbits\\n"',
    ]
    for symbol, label in vector_aliases:
        lines.append(f'  ".global {symbol}\\n.set {symbol}, {label}\\n"')
    lines += body
    lines += [
        '  ".popsection\\n"',
        ");",
        "",
        "// Сюда выполнение не попадает: вектор сброса ведёт сразу в код прошивки.",
        "int main() {",
        "  for (;;) {",
        "  }",
        "}",
        "",
    ]
    return ExactResult("\n".join(lines), end=end, bootloader=bootloader, anchors=len(anchors))


def _mismatch(program: IRProgram, hex_path: Path, end: int) -> Tuple[Optional[int], int]:
    """Первый несовпавший адрес (или None) и конец собранного образа."""
    image, segments = load_intel_hex(hex_path)
    built = {}
    for start, stop in segments:
        for address in range(start, stop):
            built[address] = image[address]
    for address in range(end):
        if built.get(address, 0xFF) != program.flash.get(address, 0xFF):
            return address, 0
    return None, max(built, default=-1) + 1


def verify_exact(program: IRProgram, raw_asm: str, result: ExactResult, compiler) -> ExactResult:
    """Собирает вариант и сверяет байты с прошивкой.

    Инструкция, собравшаяся не так, заменяется байтами, и сборка повторяется.
    """
    if not result.ok:
        return result
    forced: Set[int] = set()
    with tempfile.TemporaryDirectory(prefix="mcu_exact_") as tmp:
        hex_path = Path(tmp) / "exact.hex"
        for _ in range(_MAX_FIXUPS):
            built = compiler.compile_cpp(result.code, hex_path, mcu_type=program.mcu_type, f_cpu=program.f_cpu)
            if not built.get("success"):
                result.verified = None if "не найден" in str(built.get("error", "")) else False
                result.verify_note = str(built.get("error") or "сборка не удалась").strip()[:600]
                return result
            address, built_end = _mismatch(program, hex_path, result.end)
            if address is None:
                result.verified = True
                result.verify_note = (
                    f"Проверено: сборка даёт те же байты 0x0000..0x{result.end - 1:04X}, что и прошивка."
                )
                # За программой ld и crt дописывают неиспользуемый код; он не должен задеть загрузчик.
                if result.bootloader is not None and built_end > result.bootloader:
                    result.verify_note += (
                        f" Но сборка длиннее: до 0x{built_end:05X}, а загрузчик начинается с "
                        f"0x{result.bootloader:05X}. Такой HEX пишется только программатором ISP, "
                        "и загрузчик при этом пропадёт."
                    )
                return result
            start = next((a for a in range(address, max(address - 4, -1), -1) if a in program.records), address)
            if start in forced:
                break
            forced.add(start)
            result = emit_exact_cpp(program, raw_asm, forced)
    result.verified = False
    result.verify_note = f"Сборка расходится с прошивкой по адресу 0x{address:04X}."
    return result
