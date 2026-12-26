"""Генерация C++ из IR: статический перевод достижимых AVR-инструкций.

Fail-closed: если что-то нельзя перевести без изменения поведения, C++ не
генерируется, а причины возвращаются списком. Результат — не исходный код
прошивки: регистры, флаги, стек и SRAM эмулируются в массивах. Тайминги,
заданные счётом тактов (кроме простых циклов задержки), не сохраняются.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from core.analysis.avr_hardware_defs import get_hardware_defs
from core.analysis.dataflow import parse_disp_operand, parse_imm, parse_ptr_operand, parse_reg
from core.analysis.ir_cpp_runtime import ALU_RUNTIME, core_runtime
from core.analysis.ir_io_access_audit import audit_direct_io_accesses
from core.analysis.ir_program import (
    CALL_MNEMS,
    INDIRECT_MNEMS,
    JUMP_MNEMS,
    RETURN_MNEMS,
    IRFunction,
    IRProgram,
    call_target,
    instruction_size_at,
    is_restart,
    record_target,
    successor_addresses,
)
from core.mcu_profiles import get_mcu_profile

C, Z, N, V, S, H, T = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40
ALL_FLAGS = 0x7F
_FLAG_BIT = {"c": C, "z": Z, "n": N, "v": V, "s": S, "h": H, "t": T}
_BRANCHES = {  # мнемоника -> (бит, переход при установленном)
    "breq": (Z, True), "brne": (Z, False), "brcs": (C, True), "brlo": (C, True),
    "brcc": (C, False), "brsh": (C, False), "brmi": (N, True), "brpl": (N, False),
    "brvs": (V, True), "brvc": (V, False), "brlt": (S, True), "brge": (S, False),
    "brhs": (H, True), "brhc": (H, False), "brts": (T, True), "brtc": (T, False),
}
_FLAG_OPS = {
    f"{prefix}{letter}": (_FLAG_BIT[letter], value)
    for prefix, value in (("se", 1), ("cl", 0))
    for letter in "cznvsh"
}
_FLAG_OPS.update({"set": (T, 1), "clt": (T, 0)})
# Регистры с жёстким окном в несколько тактов: построчный перевод его не сохранит.
_TIMED_REGISTERS = {"WDTCSR", "WDTCR", "CLKPR", "SPMCSR", "SPMCR"}
_MAX_PC_FLASH = 128 * 1024  # выше — трёхбайтный адрес возврата и регистр EIND
_NEAR_FLASH = 64 * 1024     # выше — 32-битные адреса flash, RAMPZ и elpm
_FLASH_CHUNK = 0x4000       # массивы на дальней flash режутся: объект не длиннее 32 КБ
_MAX_ICALL_DEPTH = 16       # глубже — скорее всего рекурсия, стек SRAM не бесконечен
_CPP_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class _Unsupported(Exception):
    pass


@dataclass
class CppEmitResult:
    code: Optional[str]
    problems: List[str] = field(default_factory=list)   # причины отказа
    unsupported: Dict[int, str] = field(default_factory=dict)  # по адресам инструкций

    @property
    def ok(self) -> bool:
        return self.code is not None


def cpp_function_name(function: IRFunction) -> str:
    return f"fn_{function.name}" if _CPP_IDENT_RE.match(function.name) else f"fn_sub_{function.entry:04x}"


def _io_address(token: str) -> int:
    value = parse_imm(token)
    if value is None or not 0 <= value < 0x40:
        raise _Unsupported(f"некорректный адрес порта {token}")
    return value


def _data_address(token: str) -> int:
    value = parse_imm(token)
    if value is None or not 0 <= value <= 0xFFFF:
        raise _Unsupported(f"некорректный адрес данных {token}")
    return value


def _register(token: str) -> int:
    value = parse_reg(token)
    if value is None or not 0 <= value < 32:
        raise _Unsupported(f"ожидался регистр, получено {token!r}")
    return value


def _immediate(token: str) -> int:
    value = parse_imm(token)
    if value is None:
        raise _Unsupported(f"ожидалась константа, получено {token!r}")
    return value & 0xFF


def _flags_written(mnemonic: str, operands: List[str]) -> int:
    if mnemonic in {"add", "adc", "sub", "subi", "sbc", "sbci", "cp", "cpi", "cpc", "neg", "lsl", "rol"}:
        return H | S | V | N | Z | C
    if mnemonic in {"adiw", "sbiw", "com", "lsr", "asr", "ror"}:
        return S | V | N | Z | C
    if mnemonic in {"and", "andi", "or", "ori", "eor", "tst", "clr", "sbr", "cbr", "inc", "dec"}:
        return S | V | N | Z
    if mnemonic in {"mul", "muls", "mulsu", "fmul", "fmuls", "fmulsu"}:
        return Z | C
    if mnemonic == "bst":
        return T
    if mnemonic in _FLAG_OPS:
        return _FLAG_OPS[mnemonic][0]
    if mnemonic == "out" and operands and parse_imm(operands[0]) == 0x3F:
        return ALL_FLAGS
    if mnemonic == "sts" and operands and parse_imm(operands[0]) == 0x5F:
        return ALL_FLAGS
    return 0


def _flags_read(mnemonic: str, operands: List[str]) -> int:
    if mnemonic in {"adc", "rol", "ror"}:
        return C
    if mnemonic in {"sbc", "sbci", "cpc"}:
        return C | Z
    if mnemonic in _BRANCHES:
        return _BRANCHES[mnemonic][0]
    if mnemonic == "bld":
        return T
    # Вызовы/возвраты и чтения по указателю могут передать SREG дальше.
    if mnemonic in CALL_MNEMS | INDIRECT_MNEMS or mnemonic in RETURN_MNEMS or mnemonic in {"ld", "ldd"}:
        return ALL_FLAGS
    if mnemonic == "in" and len(operands) > 1 and parse_imm(operands[1]) == 0x3F:
        return ALL_FLAGS
    if mnemonic == "lds" and len(operands) > 1 and parse_imm(operands[1]) == 0x5F:
        return ALL_FLAGS
    return 0


class _Translator:
    def __init__(self, program: IRProgram):
        self.program = program
        profile = get_mcu_profile(program.mcu_type) or {}
        self.sram_size = int(profile.get("sram_size", 0))
        self.flash_size = int(profile.get("flash_size", 0))
        self.bootloader_size = int(profile.get("bootloader_size", 0))
        self.hw = get_hardware_defs(program.mcu_type)
        ram_start = next((a for a in range(0x40, 0x1000) if self.hw and self.hw.is_sram(a)), None)
        self.far_flash = self.flash_size > _NEAR_FLASH
        self.wide_pc = self.flash_size > _MAX_PC_FLASH
        self.push, self.pop = ("push24", "pop24") if self.wide_pc else ("push16", "pop16")
        # Эти регистры нужны и самой сгенерированной программе, поэтому прошивке даются копии.
        self.virtual = {**({0x5B: "g_rampz"} if self.far_flash else {}),
                        **({0x5C: "g_eind"} if self.wide_pc else {})}
        self.problems: List[str] = list(program.problems)
        self.unsupported: Dict[int, str] = {}
        self.supported = bool(ram_start and self.sram_size)
        if not self.supported:
            self.problems.append(
                f"MCU {program.mcu_type} не поддерживается генератором (нужен классический AVR)."
            )
            ram_start = ram_start or 0x100
        if program.report.truncated:
            self.problems.append("Анализ CFG обрезан по лимиту инструкций.")
        self.ram_start = ram_start
        self.ram_end = ram_start + max(self.sram_size, 1) - 1
        self.stack_size = max(self.sram_size // 8, 32)
        self.data_size = self._choose_data_size()
        self.uses_alu = False
        self.uses_lpm = False
        self.uses_icall = False

    # --- память -------------------------------------------------------------

    def _choose_data_size(self) -> int:
        size = self.sram_size // 2
        direct = []
        for record in self.program.records.values():
            ops = record["operands"]
            if record["mnemonic"] in {"lds", "sts"} and len(ops) == 2:
                value = parse_imm(ops[1 if record["mnemonic"] == "lds" else 0])
                if value is not None and self.ram_start <= value <= self.ram_end - self.stack_size:
                    direct.append(value - self.ram_start + 1)
        needed = max(direct, default=0)
        # Оставляем место самой программе: регистры, флаги и настоящий стек.
        limit = self.sram_size - self.stack_size - max(self.sram_size // 4, 128)
        return max(size, needed) if needed <= limit else size

    def _cell(self, address: int) -> str:
        if address < 0x20:
            return f"r[{address}]"
        if address < self.ram_start:
            return f"_SFR_MEM8(0x{address:02X})"
        if address < self.ram_start + self.data_size:
            return f"g_data[0x{address - self.ram_start:04X}]"
        base = self.ram_end - self.stack_size + 1
        if base <= address <= self.ram_end:
            return f"g_stack[0x{address - base:04X}]"
        raise _Unsupported(f"адрес данных 0x{address:04X} вне отображённой SRAM")

    def _read(self, address: int) -> str:
        special = {0x5D: "(uint8_t)vsp", 0x5E: "(uint8_t)(vsp >> 8)", 0x5F: "sreg_get()", **self.virtual}
        return special.get(address) or self._cell(address)

    def _check_timed(self, address: int) -> None:
        info = self.hw.lookup_mem(address) if self.hw and address < self.ram_start else None
        if info and info.name in _TIMED_REGISTERS:
            raise _Unsupported(f"запись {info.name} требует точных тактов (не переводится)")

    def _write(self, address: int, value: str) -> str:
        if address == 0x5D:
            return f"vsp_set((uint16_t)((vsp & 0xFF00) | {value}));"
        if address == 0x5E:
            return f"vsp_set((uint16_t)((vsp & 0x00FF) | ((uint16_t){value} << 8)));"
        if address == 0x5F:
            return f"sreg_set({value});"
        if address in self.virtual:
            return f"{self.virtual[address]} = {value};"
        self._check_timed(address)
        return f"{self._cell(address)} = {value};"

    def _io_read(self, io: int) -> str:
        if io >= 0x3D or io + 0x20 in self.virtual:
            return self._read(io + 0x20)
        return f"_SFR_IO8(0x{io:02X})"

    def _io_write(self, io: int, value: str) -> str:
        if io >= 0x3D or io + 0x20 in self.virtual:
            return self._write(io + 0x20, value)
        self._check_timed(io + 0x20)
        return f"_SFR_IO8(0x{io:02X}) = {value};"

    def register_comment(self, record) -> str:
        mnemonic, ops = record["mnemonic"], record["operands"]
        info = None
        if self.hw and ops:
            if mnemonic in {"in", "out", "sbi", "cbi", "sbis", "sbic"}:
                io = parse_imm(ops[1] if mnemonic == "in" else ops[0])
                info = None if io is None else self.hw.lookup_io(io)
            elif mnemonic in {"lds", "sts"} and len(ops) == 2:
                address = parse_imm(ops[1] if mnemonic == "lds" else ops[0])
                info = None if address is None else self.hw.lookup_mem(address)
        return info.name if info else ""

    # --- флаги --------------------------------------------------------------

    def live_flags(self, function: IRFunction) -> Dict[int, int]:
        """Маска флагов, используемых после каждой инструкции функции."""
        records, flash = self.program.records, self.program.flash
        body = set(function.addresses)
        successors = {a: [s for s in successor_addresses(a, records, flash, function.indirect) if s in body]
                      for a in body}
        live_in = {a: 0 for a in body}
        live_out = {a: 0 for a in body}
        changed = True
        while changed:
            changed = False
            for address in sorted(body, reverse=True):
                record = records[address]
                mnemonic, ops = record["mnemonic"], record["operands"]
                out = 0
                for successor in successors[address]:
                    out |= live_in[successor]
                if mnemonic in RETURN_MNEMS or is_restart(record) or address in function.tail_calls:
                    out = ALL_FLAGS
                value = _flags_read(mnemonic, ops) | (out & ~_flags_written(mnemonic, ops))
                if value != live_in[address] or out != live_out[address]:
                    live_in[address], live_out[address] = value, out
                    changed = True
        return live_out

    # --- циклы задержки -----------------------------------------------------

    def delay_loops(self, function: IRFunction) -> Dict[int, Tuple[List[int], int]]:
        """Простые счётные циклы ``...; brne начало`` — выполняются как есть (такты сохраняются)."""
        records, flash = self.program.records, self.program.flash
        loops: Dict[int, Tuple[List[int], int]] = {}
        for branch in function.addresses:
            record = records[branch]
            start = record_target(record)
            if record["mnemonic"] != "brne" or start is None or start >= branch or start not in records:
                continue
            body = [a for a in function.addresses if start <= a < branch]
            if not body or body[0] != start or any(
                a + records[a]["size_bytes"] != b for a, b in zip(body, body[1:] + [branch])
            ):
                continue
            ops = [records[a] for a in body if records[a]["mnemonic"] != "nop"]
            if not ops:
                continue
            names = [r["mnemonic"] for r in ops]
            registers = [parse_reg(r["operands"][0]) for r in ops if r["operands"]]
            counter = (len(ops) == 1 and names[0] in {"sbiw", "dec"}) or (
                names[0] == "subi" and all(n == "sbci" for n in names[1:]) and len(ops) <= 4
            )
            if not counter or len(set(registers)) != len(ops):
                continue
            inner = set(body[1:]) | {branch}
            if any(
                successor in inner
                for a in function.addresses if a not in body and a != branch
                for successor in successor_addresses(a, records, flash, function.indirect)
            ) or function.entry in inner:
                continue
            loops[start] = (body, branch)
        return loops

    def delay_loop_code(self, body: List[int], branch: int, live: int) -> List[str]:
        records = self.program.records
        template: List[str] = []
        operands: List[str] = []
        loads: List[str] = []
        stores: List[str] = []
        written = 0
        index = 0
        for address in body:
            record = records[address]
            mnemonic, ops = record["mnemonic"], record["operands"]
            if mnemonic == "nop":
                template.append("nop")
                continue
            written |= _flags_written(mnemonic, ops)
            reg = _register(ops[0])
            variable = f"c{index}"
            if mnemonic == "sbiw":
                if reg not in (24, 26, 28, 30):
                    raise _Unsupported("sbiw с неподходящим регистром")
                template.append(f"sbiw %{index}, {_immediate(ops[1])}")
                operands.append(f'"+w"({variable})')
                loads.append(f"uint16_t {variable} = pair({reg});")
                stores.append(f"set_pair({reg}, {variable});")
            else:
                if mnemonic == "dec":
                    template.append(f"dec %{index}")
                    operands.append(f'"+r"({variable})')
                else:
                    if reg < 16:
                        raise _Unsupported("subi/sbci требуют r16..r31")
                    template.append(f"{mnemonic} %{index}, {_immediate(ops[1])}")
                    operands.append(f'"+d"({variable})')
                loads.append(f"uint8_t {variable} = r[{reg}];")
                stores.append(f"r[{reg}] = {variable};")
            index += 1
        code = "\\n\\t".join(["1: " + template[0], *template[1:], "brne 1b", f"in %{index}, __SREG__"])
        operands.append('"=r"(sreg)')
        return [
            f"{{  // цикл задержки 0x{body[0]:04X}..0x{branch:04X}: те же инструкции, такты сохранены",
            "  " + " ".join(loads),
            "  uint8_t sreg;",
            f'  __asm__ volatile("{code}" : {", ".join(operands)});',
            "  " + " ".join(stores),
            f"  flags_from(sreg, 0x{written & live:02X});",
            "}",
        ]

    # --- инструкции ---------------------------------------------------------

    def translate(self, function: IRFunction, address: int, live: int) -> List[str]:
        record = self.program.records[address]
        mnemonic: str = record["mnemonic"]
        ops: List[str] = list(record["operands"])
        size = int(record["size_bytes"])
        following = address + size
        mask = f"0x{_flags_written(mnemonic, ops) & live:02X}"
        at = f"0x{address:04X}"
        records = self.program.records

        def label(target: Optional[int]) -> str:
            if target is None or target not in records:
                raise _Unsupported("цель перехода вне кода программы")
            return f"L_{target:04X}"

        def skip(condition: str) -> List[str]:
            if following not in records:
                raise _Unsupported("пропуск инструкции вне кода программы")
            landing = following + instruction_size_at(following, records, self.program.flash)
            return [f"if ({condition}) goto {label(landing)};"]

        def reg(index: int) -> int:
            if index >= len(ops):
                raise _Unsupported("не хватает операндов")
            return _register(ops[index])

        def alu(text: str) -> List[str]:
            self.uses_alu = True
            return [text]

        if address in self.program.tables.unresolved:
            raise _Unsupported("таблица переходов не распознана: цели неизвестны")
        if mnemonic in {"ijmp", "eijmp"} and (address in function.indirect or address in function.tail_calls):
            cases = [f"  case 0x{t // 2:04X}: goto {label(t)};" for t in function.indirect.get(address, [])]
            for target in function.tail_calls.get(address, []):  # конструктор вернётся вызвавшему
                callee = self.program.functions.get(target)
                if callee is None:
                    raise _Unsupported(f"вызываемая функция 0x{target:04X} не разобрана")
                cases.append(f"  case 0x{target // 2:04X}: return {cpp_function_name(callee)}();")
            z = "((uint32_t)g_eind << 16) | pair(30)" if mnemonic == "eijmp" else "pair(30)"
            return [f"switch ({z}) {{", *cases, f"  default: trap({at});", "}"]
        if mnemonic in INDIRECT_MNEMS:
            if not self.program.indirect_targets:
                raise _Unsupported("косвенный переход/вызов: в прошивке не найдено ни одного адреса функции")
            self.uses_icall = True
            z = "((uint32_t)g_eind << 16) | pair(30)" if mnemonic in {"eicall", "eijmp"} else "pair(30)"
            if mnemonic in {"ijmp", "eijmp"}:  # хвостовой вызов: цель вернётся вызвавшему
                return [f"return fw_icall({z}, {at});"]
            word = f"0x{following // 2:04X}"
            return [f"{self.push}({word}, {at});", f"if (fw_icall({z}, {at}) != {word}) trap({at});"]
        if mnemonic in CALL_MNEMS:
            if is_restart(record):
                return ["restart();"]
            target = call_target(record)
            if target is None:
                if record_target(record) == following:
                    size_note = "3 байт" if self.wide_pc else "2 байт"
                    return [f"{self.push}(0x{following // 2:04X}, {at});  // резервирование {size_note} стека"]
                raise _Unsupported("цель вызова не определена")
            callee = self.program.functions.get(target)
            if callee is None:
                raise _Unsupported(f"вызываемая функция 0x{target:04X} не разобрана")
            word = f"0x{following // 2:04X}"
            return [f"{self.push}({word}, {at});", f"if ({cpp_function_name(callee)}() != {word}) trap({at});"]
        if mnemonic in JUMP_MNEMS:
            if is_restart(record):
                return ["restart();"]
            target = record_target(record)
            jump = f"goto {label(target)};"
            return ["__builtin_avr_nop();", jump] if target == address else [jump]
        if mnemonic == "ret":
            if function.is_isr:
                raise _Unsupported("ret в обработчике прерывания (не переводится)")
            return [f"return {self.pop}({at});"]
        if mnemonic == "reti":
            if not function.is_isr:
                raise _Unsupported("reti вне обработчика прерывания")
            # Снимает адрес, зарезервированный при входе в прерывание (I ставит reti из ISR()).
            return [f"vsp_set((uint16_t)(vsp + {3 if self.wide_pc else 2}));", "return 0;"]
        if mnemonic in _BRANCHES:
            bit, expected = _BRANCHES[mnemonic]
            test = f"sr & 0x{bit:02X}"
            return [f"if ({test if expected else f'!({test})'}) goto {label(record_target(record))};"]
        if mnemonic in {"brie", "brid"}:
            test = "SREG & 0x80" if mnemonic == "brie" else "!(SREG & 0x80)"
            return [f"if ({test}) goto {label(record_target(record))};"]
        if mnemonic == "cpse":
            return skip(f"r[{reg(0)}] == r[{reg(1)}]")
        if mnemonic in {"sbrc", "sbrs"}:
            condition = f"r[{reg(0)}] & 0x{1 << (_immediate(ops[1]) & 7):02X}"
            return skip(condition if mnemonic == "sbrs" else f"!({condition})")
        if mnemonic in {"sbic", "sbis"}:
            condition = f"_SFR_IO8(0x{_io_address(ops[0]):02X}) & _BV({_immediate(ops[1]) & 7})"
            return skip(condition if mnemonic == "sbis" else f"!({condition})")
        if mnemonic in {"sbi", "cbi"}:
            io, bit = _io_address(ops[0]), _immediate(ops[1]) & 7
            self._check_timed(io + 0x20)
            if mnemonic == "sbi":
                return [f"_SFR_IO8(0x{io:02X}) |= _BV({bit});"]
            return [f"_SFR_IO8(0x{io:02X}) &= (uint8_t)~_BV({bit});"]

        if mnemonic in {"ldi", "ser"}:
            value = 0xFF if mnemonic == "ser" else _immediate(ops[1])
            return [f"r[{reg(0)}] = 0x{value:02X};"]
        if mnemonic == "mov":
            return [f"r[{reg(0)}] = r[{reg(1)}];"]
        if mnemonic == "movw":
            return [f"set_pair({reg(0)}, pair({reg(1)}));"]
        if mnemonic in {"add", "adc", "lsl", "rol"}:
            d = reg(0)
            source = f"r[{d}]" if mnemonic in {"lsl", "rol"} else f"r[{reg(1)}]"
            helper = "do_adc" if mnemonic in {"adc", "rol"} else "do_add"
            return alu(f"r[{d}] = {helper}(r[{d}], {source}, {mask});")
        if mnemonic in {"sub", "subi", "sbc", "sbci", "cp", "cpi", "cpc"}:
            d = reg(0)
            immediate = mnemonic in {"subi", "sbci", "cpi"}
            source = f"0x{_immediate(ops[1]):02X}" if immediate else f"r[{reg(1)}]"
            if mnemonic in {"cp", "cpi"}:
                return alu(f"do_cp(r[{d}], {source}, {mask});")
            if mnemonic == "cpc":
                return alu(f"do_cpc(r[{d}], {source}, {mask});")
            helper = "do_sbc" if mnemonic in {"sbc", "sbci"} else "do_sub"
            return alu(f"r[{d}] = {helper}(r[{d}], {source}, {mask});")
        if mnemonic in {"and", "andi", "or", "ori", "eor", "sbr", "cbr", "tst", "clr"}:
            d = reg(0)
            if mnemonic == "tst":
                return alu(f"do_and(r[{d}], r[{d}], {mask});")
            if mnemonic == "clr":
                return alu(f"r[{d}] = do_eor(r[{d}], r[{d}], {mask});")
            helper = {"and": "do_and", "andi": "do_and", "cbr": "do_and", "or": "do_or",
                      "ori": "do_or", "sbr": "do_or", "eor": "do_eor"}[mnemonic]
            if mnemonic in {"andi", "ori", "sbr", "cbr"}:
                value = _immediate(ops[1])
                value = (~value & 0xFF) if mnemonic == "cbr" else value
                source = f"0x{value:02X}"
            else:
                source = f"r[{reg(1)}]"
            return alu(f"r[{d}] = {helper}(r[{d}], {source}, {mask});")
        if mnemonic in {"com", "neg", "inc", "dec", "lsr", "asr", "ror"}:
            d = reg(0)
            return alu(f"r[{d}] = do_{mnemonic}(r[{d}], {mask});")
        if mnemonic == "swap":
            d = reg(0)
            return [f"r[{d}] = (uint8_t)((r[{d}] << 4) | (r[{d}] >> 4));"]
        if mnemonic in {"adiw", "sbiw"}:
            d, k = reg(0), _immediate(ops[1])
            if d not in (24, 26, 28, 30) or k > 63:
                raise _Unsupported(f"некорректная форма {mnemonic}")
            return alu(f"set_pair({d}, do_{mnemonic}<{k}>(pair({d}), {mask}));")
        if mnemonic in {"mul", "muls", "mulsu", "fmul", "fmuls", "fmulsu"}:
            return alu(f"do_{mnemonic}(r[{reg(0)}], r[{reg(1)}], {mask});")
        if mnemonic == "bst":
            return [f"flags_from((r[{reg(0)}] & 0x{1 << (_immediate(ops[1]) & 7):02X}) ? 0x40 : 0, 0x{live & T:02X});"]
        if mnemonic == "bld":
            d, bit = reg(0), _immediate(ops[1]) & 7
            return [f"r[{d}] = (sr & 0x40) ? (r[{d}] | 0x{1 << bit:02X}) : (r[{d}] & 0x{~(1 << bit) & 0xFF:02X});"]
        if mnemonic in _FLAG_OPS:
            bit, value = _FLAG_OPS[mnemonic]
            return [f"sr |= 0x{bit:02X};" if value else f"sr &= 0x{0xFF & ~bit:02X};"]
        if mnemonic in {"sei", "cli"}:
            return [f"{mnemonic}();"]
        if mnemonic == "in":
            return [f"r[{reg(0)}] = {self._io_read(_io_address(ops[1]))};"]
        if mnemonic == "out":
            return [self._io_write(_io_address(ops[0]), f"r[{reg(1)}]")]
        if mnemonic == "lds":
            return [f"r[{reg(0)}] = {self._read(_data_address(ops[1]))};"]
        if mnemonic == "sts":
            return [self._write(_data_address(ops[0]), f"r[{reg(1)}]")]
        if mnemonic in {"ld", "ldd", "st", "std"}:
            return self._pointer_access(mnemonic, ops, at)
        if mnemonic == "lpm" or mnemonic == "elpm" and self.far_flash:
            self.uses_lpm = True
            z = "far_z()" if mnemonic == "elpm" else "pair(30)"  # elpm читает по RAMPZ:Z
            if not ops:
                return [f"r[0] = fw_lpm({z}, {at});"]
            d = reg(0)
            pointer = parse_ptr_operand(ops[1])
            if pointer is None or pointer[0] != 30 or pointer[1] == "-":
                raise _Unsupported(f"неподдерживаемая форма {mnemonic}")
            if pointer[1] == "+" and mnemonic == "elpm":
                return [f"{{ const uint32_t p = far_z(); r[{d}] = fw_lpm(p, {at}); set_far_z(p + 1); }}"]
            if pointer[1] == "+":
                return [f"{{ const uint16_t p = pair(30); r[{d}] = fw_lpm(p, {at}); set_pair(30, p + 1); }}"]
            return [f"r[{d}] = fw_lpm({z}, {at});"]
        if mnemonic == "push":
            return [f"push8(r[{reg(0)}], {at});"]
        if mnemonic == "pop":
            return [f"r[{reg(0)}] = pop8({at});"]
        if mnemonic in {"nop", "sleep", "wdr"}:
            return [f"__builtin_avr_{mnemonic}();"]
        raise _Unsupported(f"инструкция {mnemonic} не поддерживается")

    def _pointer_access(self, mnemonic: str, ops: List[str], at: str) -> List[str]:
        load = mnemonic in {"ld", "ldd"}
        pointer_token, register_token = (ops[1], ops[0]) if load else (ops[0], ops[1])
        d = _register(register_token)
        displaced = parse_disp_operand(pointer_token)
        if displaced is not None:
            low, offset = displaced
            address = f"(uint16_t)(pair({low}) + {offset})"
            return [f"r[{d}] = mem_read({address}, {at});" if load else f"mem_write({address}, r[{d}], {at});"]
        pointer = parse_ptr_operand(pointer_token)
        if pointer is None:
            raise _Unsupported(f"неподдерживаемый указатель {pointer_token}")
        low, mode = pointer
        access = f"r[{d}] = mem_read(p, {at});" if load else f"mem_write(p, r[{d}], {at});"
        if mode == "+":
            return [f"{{ const uint16_t p = pair({low}); {access} set_pair({low}, p + 1); }}"]
        if mode == "-":
            return [f"{{ const uint16_t p = pair({low}) - 1; set_pair({low}, p); {access} }}"]
        return [access.replace("(p, ", f"(pair({low}), ")]

    # --- функции ------------------------------------------------------------

    def isr_leaves_state_visible(self) -> bool:
        """Прерывание может менять регистры или SREG, видимые прерванному коду.

        Тогда эмулируемые регистры и флаги должны быть volatile: компилятор не
        вправе держать их копии через точку прерывания.
        """
        functions, records = self.program.functions, self.program.records
        callees = {e: [t for t in self.program.callees_of(e) if t in functions] for e in functions}
        own, saved, flags = {}, {}, {}
        for entry, function in functions.items():
            used, pushed, popped, writes = set(), set(), set(), False
            for address in function.addresses:
                record = records[address]
                if record["mnemonic"] in CALL_MNEMS | {"icall", "eicall"}:  # регистры вызова — из тела функции
                    continue
                used.update(record.get("register_reads", []))
                used.update(record.get("register_writes", []))
                if record["mnemonic"] == "push":
                    pushed.update(record["operands"][:1])
                elif record["mnemonic"] == "pop":
                    popped.update(record["operands"][:1])
                elif record["mnemonic"] != "reti" and _flags_written(record["mnemonic"], record["operands"]):
                    writes = True
            own[entry], saved[entry], flags[entry] = used, pushed & popped, writes
        # Наименьшая фиксированная точка: вызовы по указателю образуют циклы.
        exposed = {e: set() for e in functions}
        changed = True
        while changed:
            changed = False
            for entry in functions:
                used = set(own[entry])
                for target in callees[entry]:
                    used |= exposed[target]
                    if flags[target] and not flags[entry]:
                        flags[entry] = changed = True
                used -= saved[entry]
                if used != exposed[entry]:
                    exposed[entry], changed = used, True

        def restores_sreg(entry: int) -> bool:
            """`in rS, SREG` раньше первого изменения флагов и `out SREG, rS` в обработчике."""
            saved_in: Set[str] = set()
            restored: Set[str] = set()
            dirty = False
            for address in sorted(functions[entry].addresses):
                record = records[address]
                mnemonic, operands = record["mnemonic"], record["operands"]
                if mnemonic == "in" and len(operands) == 2 and parse_imm(operands[1]) == 0x3F and not dirty:
                    saved_in.add(operands[0])
                elif mnemonic == "out" and len(operands) == 2 and parse_imm(operands[0]) == 0x3F:
                    restored.add(operands[1])
                elif mnemonic in CALL_MNEMS | {"icall", "eicall"} or _flags_written(mnemonic, operands):
                    dirty = True
            return bool(saved_in & restored)

        handlers = {v.handler for v in self.program.vectors if v.handler in functions}
        return any(exposed[h] or (flags[h] and not restores_sreg(h)) for h in handlers)

    def icall_dispatcher(self) -> List[str]:
        """``fw_icall``: переход по значению указателя к переведённой функции."""
        pc_type = "uint32_t" if self.wide_pc else "uint16_t"
        at_type = "uint32_t" if self.far_flash else "uint16_t"
        cases = ["    case 0x0000: restart();  // вызов по нулевому указателю — перезапуск"]
        for value, callee in sorted(self.program.indirect_targets.items()):
            function = self.program.functions[callee]
            cases.append(f"    case 0x{value // 2:04X}: result = {cpp_function_name(function)}(); break;")
        z_type = "uint32_t" if self.wide_pc else "uint16_t"
        return [
            "// Вызов и переход по указателю (icall/ijmp): адреса функций, которые встречаются",
            "// в прошивке как данные. Неизвестный адрес или слишком глубокая вложенность",
            "// останавливают МК (trap_address).",
            f"static {pc_type} fw_icall({z_type} z, {at_type} at) {{",
            "  static uint8_t depth;",
            f"  if (++depth > {_MAX_ICALL_DEPTH}) trap(at);",
            f"  {pc_type} result = 0;",
            "  switch (z) {",
            *cases,
            "    default: trap(at);",
            "  }",
            "  --depth;",
            "  return result;",
            "}",
        ]

    def function_body(self, function: IRFunction) -> List[str]:
        program, records = self.program, self.program.records
        live = self.live_flags(function)
        loops = self.delay_loops(function)
        absorbed = {a for body, branch in loops.values() for a in body[1:] + [branch]}
        order = [a for a in function.addresses if a not in absorbed]
        labels = program.labels_for(function)
        lines: List[str] = []
        if order and order[0] != function.entry:
            lines.append(f"  goto L_{function.entry:04X};")
        deferred_sreg: Set[int] = set()
        for index, address in enumerate(order):
            record = records[address]
            if address in deferred_sreg:
                continue
            if address in labels:
                lines.append(f"L_{address:04X}:")
            text = f"{record['mnemonic']} {', '.join(record['operands'])}".strip()
            comment = f"// {address:04X}: {text}"
            register = self.register_comment(record)
            comment += f"  ({register})" if register else ""
            try:
                if address in loops:
                    body, branch = loops[address]
                    code = self.delay_loop_code(body, branch, live[branch])
                    following = branch + records[branch]["size_bytes"]
                elif (
                    record["mnemonic"] == "out" and parse_imm(record["operands"][0]) == 0x3F
                    and index + 1 < len(order) and order[index + 1] == address + 2
                    and order[index + 1] not in labels
                    and records[order[index + 1]]["mnemonic"] == "out"
                    and parse_imm(records[order[index + 1]]["operands"][0]) == 0x3D
                ):
                    # AVR разрешает прерывания лишь после следующей инструкции (запись SPL).
                    nxt = order[index + 1]
                    spl = self.translate(function, nxt, live[nxt])
                    source = f"r[{_register(record['operands'][1])}]"
                    code = [
                        f"{{ const uint8_t sreg = {source}; flags_from(sreg, 0x7F);",
                        f"  {spl[0]}  // {nxt:04X}: запись SPL до включения прерываний",
                        "  set_i(sreg); }",
                    ]
                    deferred_sreg.add(nxt)
                    following = nxt + 2
                else:
                    code = self.translate(function, address, live[address])
                    following = address + record["size_bytes"]
            except (_Unsupported, IndexError) as exc:
                self.unsupported[address] = str(exc) or "некорректные операнды"
                code, following = [], address + record["size_bytes"]
            if address not in loops and any(
                target <= address
                for target in successor_addresses(address, records, program.flash, function.indirect)
            ):
                lines.append("  loop_sync();")
            if code:
                lines.append(f"  {code[0]}" + ("" if code[0].startswith("{") else f"  {comment}"))
                if code[0].startswith("{"):
                    lines[-1] = f"  {code[0]}" + (f"  {comment}" if "//" not in code[0] else "")
                lines.extend(f"  {line}" for line in code[1:])
            else:
                lines.append(f"  ;  {comment}")
            # Переход на следующий адрес, если он не идёт следом в тексте.
            next_index = index + 1
            while next_index < len(order) and order[next_index] in deferred_sreg:
                next_index += 1
            next_emitted = order[next_index] if next_index < len(order) else None
            falls = not (
                record["mnemonic"] in RETURN_MNEMS | JUMP_MNEMS | {"ijmp", "eijmp"}
                or is_restart(record)
            )
            if falls:
                if following not in records and address in program.report.nonreturning_calls:
                    lines.append(f"  trap(0x{address:04X});  // вызываемая функция не возвращается")
                elif following not in records:
                    self.unsupported.setdefault(address, "выполнение уходит за пределы кода программы")
                elif following != next_emitted:
                    lines.append(f"  goto L_{following:04X};")
                    labels.add(following)
        # Метки, добавленные переходами выше, должны существовать в тексте.
        return self._ensure_labels(lines, function, order)

    def _ensure_labels(self, lines: List[str], function: IRFunction, order: List[int]) -> List[str]:
        referenced = set(re.findall(r"goto (L_[0-9A-F]{4,6});", "\n".join(lines)))
        defined = {line[:-1] for line in lines if line.startswith("L_") and line.endswith(":")}
        missing = referenced - defined
        for name in sorted(missing):
            marker = f"// {name[2:]}: "
            position = next((i for i, line in enumerate(lines) if marker in line), None)
            if position is None:
                self.unsupported.setdefault(int(name[2:], 16), "нет кода для метки перехода")
                continue
            lines.insert(position, f"{name}:")
        return [line for line in lines if not (line.startswith("L_") and line[:-1] not in referenced)]

    # --- данные flash -------------------------------------------------------

    def flash_segments(self) -> List[Tuple[int, bytes]]:
        """Байты flash, которые может прочитать ``lpm``/``elpm``."""
        records, flash = self.program.records, self.program.flash
        ranges: List[Tuple[int, int]] = []
        dynamic = False
        for function in self.program.functions.values():
            body = set(function.addresses)
            for address in function.addresses:
                record = records[address]
                if record["mnemonic"] not in {"lpm", "elpm"}:
                    continue
                pending = list(successor_addresses(address, records, flash, function.indirect))
                seen: Set[int] = set()
                while pending:
                    current = pending.pop()
                    if current in body and current not in seen:
                        seen.add(current)
                        pending.extend(successor_addresses(current, records, flash, function.indirect))
                effects = [e for e in record.get("memory_effects", []) if e.get("space") == "flash"]
                if address in seen or not effects or not all(
                    e.get("resolved") and "address" in e for e in effects
                ):
                    dynamic = True
                else:
                    ranges.extend((int(e["address"], 16), int(e["address"], 16) + 1) for e in effects)
        if self.program.reset_address > self.program.table_end:
            ranges.append((self.program.table_end, self.program.reset_address))
        if dynamic:
            top = self.flash_size - self.bootloader_size
            used = [a for a, value in flash.items() if a < top and value != 0xFF]
            ranges = [(0, max(used, default=0) + 1)]
        merged: List[List[int]] = []
        for start, end in sorted((s & ~1, (e + 1) & ~1) for s, e in ranges):
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        segments = []
        for start, end in merged:
            if any(a not in flash for a in range(start, end)):
                self.problems.append(f"Нет байтов flash 0x{start:04X}..0x{end - 1:04X} для lpm.")
                continue
            segments.append((start, bytes(flash[a] for a in range(start, end))))
        return segments


def _flash_code(segments: List[Tuple[int, bytes]], far: bool) -> List[str]:
    lines = ["// Байты исходной прошивки, читаемые через lpm (таблицы PROGMEM, начальные значения .data)."]
    if far:
        segments = [(start + i, data[i:i + _FLASH_CHUNK])
                    for start, data in segments for i in range(0, len(data), _FLASH_CHUNK)]
    for start, data in segments:
        lines.append(f"static const uint8_t flash_{start:04X}[] PROGMEM = {{")
        for offset in range(0, len(data), 16):
            lines.append("  " + ", ".join(f"0x{b:02X}" for b in data[offset:offset + 16]) + ",")
        lines.append("};")
    bits = "uint32_t" if far else "uint16_t"
    lines.append(f"FW_NOINLINE uint8_t fw_lpm({bits} a, {bits} at) {{")
    for start, data in segments:
        offset = f"({bits})(a - 0x{start:04X})"
        read = (f"pgm_read_byte_far(pgm_get_far_address(flash_{start:04X}) + {offset})" if far
                else f"pgm_read_byte(&flash_{start:04X}[{offset}])")
        lines.append(f"  if ({offset} < 0x{len(data):04X}) return {read};")
    lines += ["  trap(at);", "}"]
    return lines


def emit_cpp(program: IRProgram) -> CppEmitResult:
    """Переводит программу в C++ или возвращает причины отказа."""
    translator = _Translator(program)
    if not translator.supported:  # остальные причины — следствия чужой карты памяти
        return CppEmitResult(None, list(dict.fromkeys(translator.problems)), {})
    functions = sorted(program.functions.values(), key=lambda f: f.entry)
    reset = program.functions.get(program.reset_address)
    if reset is None:
        translator.problems.append("Не найдена функция reset.")
    bodies = {f.entry: translator.function_body(f) for f in functions}
    segments = translator.flash_segments() if translator.uses_lpm else []
    problems = list(dict.fromkeys(translator.problems))
    if problems or translator.unsupported:
        return CppEmitResult(None, problems, dict(sorted(translator.unsupported.items())))

    register_qualifier = "volatile " if translator.isr_leaves_state_visible() else ""
    pc_type = "uint32_t" if translator.wide_pc else "uint16_t"
    handlers = ", ".join(v.name for v in program.vectors if v.handler is not None) or "нет"
    lines = [
        "// C++, сгенерированный из IR: статический перевод инструкция-в-инструкцию.",
        "// Это НЕ исходный код прошивки: регистры, флаги, стек и SRAM эмулируются в массивах.",
        f"// MCU {program.mcu_type} · reset 0x{program.reset_address:04X} · прерывания: {handlers}",
        "// Поведение не проверено: соберите и сравните с оригиналом (например, в SimulIDE).",
        "// Код в несколько раз медленнее оригинала. Длительности, заданные счётом тактов (кроме простых",
        "// циклов задержки), не сохраняются: pulseIn, SoftwareSerial и Servo ведут себя иначе.",
        "// Те же байты и тайминг даёт «Точный C++».",
        "// Обращение вне отображённой памяти останавливает МК: адрес в fw::trap_address.",
        "// Standalone avr-g++ build, NOT an Arduino sketch: no setup()/loop() or Arduino core main().",
        "#if defined(ARDUINO)",
        '#error "Standalone reconstructed AVR C++: compile without Arduino core; setup()/loop() conversion is not implemented"',
        "#endif",
        "#include <avr/io.h>",
        "#include <avr/interrupt.h>",
    ]
    if segments:
        lines.append("#include <avr/pgmspace.h>")
    lines += [
        "#include <stdint.h>",
        "",
        f'static_assert(RAMEND == 0x{translator.ram_end:04X}, "Код сгенерирован для {program.mcu_type}");',
        "",
        "namespace fw {",
        "",
        f"constexpr uint16_t kRamStart = 0x{translator.ram_start:04X};",
        f"constexpr uint16_t kDataSize = 0x{translator.data_size:04X};",
        f"constexpr uint16_t kStackSize = 0x{translator.stack_size:04X};",
        f"constexpr uint16_t kStackBase = 0x{translator.ram_end - translator.stack_size + 1:04X};",
        core_runtime(register_qualifier, translator.far_flash, translator.wide_pc).rstrip(),
    ]
    if translator.uses_alu:
        lines.append(ALU_RUNTIME.rstrip())
    if segments:
        lines += ["", *_flash_code(segments, translator.far_flash)]
    lines.append("")
    lines += [f"static {pc_type} {cpp_function_name(f)}();" for f in functions]
    if translator.uses_icall:
        at_type = "uint32_t" if translator.far_flash else "uint16_t"
        lines.append(f"static {pc_type} fw_icall({pc_type} z, {at_type} at);")
    pointed = set(program.indirect_targets.values()) if translator.uses_icall else set()
    for function in functions:
        callers = ", ".join(program.functions[a].name for a in sorted(function.callers))
        if function.entry in pointed:
            callers = ", ".join(filter(None, (callers, "по указателю (fw_icall)")))
        lines += [
            "",
            f"// {function.name} @ 0x{function.entry:04X}" + (f", вызывается из: {callers}" if callers else ""),
            f"static {pc_type} {cpp_function_name(function)}() {{",
            *bodies[function.entry],
            "}",
        ]
    if translator.uses_icall:
        lines += ["", *translator.icall_dispatcher()]
    lines += ["", "}  // namespace fw", ""]
    for vector in program.vectors:
        if vector.handler is None:
            lines += [f"EMPTY_INTERRUPT(__vector_{vector.number});  // {vector.name}: в оригинале reti", ""]
            continue
        lines += [
            f"ISR(__vector_{vector.number}) {{  // {vector.name}",
            f"  fw::vsp_set((uint16_t)(fw::vsp - {3 if translator.wide_pc else 2}));  // место адреса прерванного кода",
            f"  (void)fw::{cpp_function_name(program.functions[vector.handler])}();",
            "}",
            "",
        ]
    lines += [
        "int main() {",
        "  fw::vsp = RAMEND;  // значение SP после аппаратного сброса",
        f"  (void)fw::{cpp_function_name(reset)}();",
        "  for (;;) {",
        "  }",
        "}",
        "",
    ]
    source = "\n".join(lines)
    io_errors = audit_direct_io_accesses(program, source, translator.ram_start)
    if io_errors:
        return CppEmitResult(None, list(io_errors))
    return CppEmitResult(source)
