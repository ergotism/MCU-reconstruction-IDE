"""Тексты вкладок «ASM-скелет» и «IR-скелет» по программе из ``ir_program``.

Это инвентаризация достижимого кода, а не доказательство эквивалентности.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set

from core.analysis.avr_hardware_defs import get_hardware_defs
from core.analysis.dataflow import parse_imm, parse_reg
from core.analysis.ir_program import (
    CALL_MNEMS,
    JUMP_MNEMS,
    IRFunction,
    IRProgram,
    call_target,
    is_branch,
    is_restart,
    record_target,
)
from core.mcu_profiles import get_mcu_profile

_ALU_SYMBOLS = {
    "add": "+", "adc": "+", "sub": "-", "subi": "-", "sbc": "-", "sbci": "-",
    "and": "&", "andi": "&", "cbr": "& ~", "or": "|", "ori": "|", "sbr": "|", "eor": "^",
    "cp": "-", "cpi": "-", "cpc": "-",
}
_CONDITIONS = {
    "breq": "Z", "brne": "!Z", "brcs": "C", "brlo": "C", "brcc": "!C", "brsh": "!C",
    "brmi": "N", "brpl": "!N", "brvs": "V", "brvc": "!V", "brlt": "S", "brge": "!S",
    "brhs": "H", "brhc": "!H", "brts": "T", "brtc": "!T", "brie": "I", "brid": "!I",
}


class _Names:
    """Имена регистров периферии и функций для комментариев."""

    def __init__(self, program: IRProgram):
        self.program = program
        self.hw = get_hardware_defs(program.mcu_type)
        flash_size = int((get_mcu_profile(program.mcu_type) or {}).get("flash_size", 0))
        self.return_bytes = 3 if flash_size > 128 * 1024 else 2

    def io(self, address: Optional[int]) -> str:
        info = self.hw.lookup_io(address) if self.hw and address is not None else None
        return info.name if info else ""

    def mem(self, address: Optional[int]) -> str:
        info = self.hw.lookup_mem(address) if self.hw and address is not None else None
        return info.name if info else ""

    def target(self, address: Optional[int]) -> str:
        if address is None:
            return "?"
        function = self.program.functions.get(address)
        return function.name if function else f"L_{address:04X}"


def _table_targets(function: IRFunction, address: int, names: _Names) -> str:
    """Куда ведёт ``ijmp``/``eijmp`` по таблице: ветви ``switch`` или конструкторы."""
    cases = ", ".join(names.target(a) for a in function.indirect.get(address, []))
    calls = ", ".join(names.target(a) for a in function.tail_calls.get(address, []))
    return " · ".join(text for text in (f"switch: {cases}" if cases else "", f"call {calls}" if calls else "") if text)


def _reg_list(registers: Iterable[str]) -> str:
    ordered = sorted(set(registers), key=lambda name: int(name[1:]))
    return ",".join(ordered) if ordered else "—"


def _effect_label(effect: Mapping[str, Any], names: _Names) -> str:
    space = effect.get("space")
    label = str(effect.get("detail") or "") if space == "peripheral" else ""
    if not label and "address" in effect:
        address = int(effect["address"], 16)
        label = names.mem(address) if space == "peripheral" else ""
        label = label or f"{space}[0x{address:04X}]"
    if not label and "address_range" in effect:
        low, high = effect["address_range"]
        label = f"{space}[{low}..{high}]"
    if not label:
        label = f"{space}[?]"
    return label if effect.get("resolved", False) else f"{label} (не разрешено)"


def _memory_note(record: Mapping[str, Any], names: _Names) -> str:
    access = {"read": "R", "write": "W"}
    return "; ".join(
        f"{access.get(e.get('access'), 'RW')} {_effect_label(e, names)}" for e in record.get("memory_effects", [])
    )


def describe_operation(record: Mapping[str, Any], names: _Names) -> str:
    """Операция инструкции в виде присваивания с шириной значения."""
    mnemonic = record["mnemonic"]
    ops: Sequence[str] = record["operands"]
    a = ops[0] if ops else ""
    b = ops[1] if len(ops) > 1 else ""
    imm = parse_imm(b)
    literal = f"0x{imm & 0xFF:02X}" if imm is not None else b
    if mnemonic in {"ldi", "ser"}:
        return f"{a}:u8 = {'0xFF' if mnemonic == 'ser' else literal}"
    if mnemonic == "mov":
        return f"{a}:u8 = {b}"
    if mnemonic in {"movw", "adiw", "sbiw"}:
        low = parse_reg(a)
        pair = f"r{low + 1}:r{low}" if low is not None else a
        if mnemonic == "movw":
            source = parse_reg(b)
            return f"{pair}:u16 = r{source + 1}:r{source}" if source is not None else f"{pair}:u16 = {b}"
        return f"{pair}:u16 = {pair} {'+' if mnemonic == 'adiw' else '-'} {imm}"
    if mnemonic in _ALU_SYMBOLS:
        right = literal if imm is not None else b
        carry = " + C" if mnemonic == "adc" else (" - C" if mnemonic in {"sbc", "sbci", "cpc"} else "")
        expression = f"{a} {_ALU_SYMBOLS[mnemonic]} {right}{carry}"
        if mnemonic in {"cp", "cpi", "cpc"}:
            return f"flags = {expression}"
        return f"{a}:u8 = {expression}"
    unary = {
        "com": f"~{a}", "neg": f"-{a}", "inc": f"{a} + 1", "dec": f"{a} - 1", "lsl": f"{a} << 1",
        "lsr": f"{a} >> 1", "asr": f"(i8){a} >> 1", "rol": f"({a} << 1) | C",
        "ror": f"({a} >> 1) | (C << 7)", "swap": f"({a} << 4) | ({a} >> 4)", "clr": "0",
    }
    if mnemonic in unary:
        return f"{a}:u8 = {unary[mnemonic]}"
    if mnemonic == "tst":
        return f"flags = {a}"
    if mnemonic.startswith(("mul", "fmul")):
        return f"r1:r0:u16 = {mnemonic}({a}, {b})"
    if mnemonic in {"bst", "bld"}:
        return f"T = {a}[{b}]" if mnemonic == "bst" else f"{a}[{b}] = T"
    if mnemonic in {"sei", "cli"}:
        return f"I = {1 if mnemonic == 'sei' else 0}"
    if mnemonic in {"set", "clt"}:
        return f"T = {1 if mnemonic == 'set' else 0}"
    if len(mnemonic) == 3 and mnemonic[:2] in {"se", "cl"}:
        return f"{mnemonic[2].upper()} = {1 if mnemonic[0] == 's' else 0}"
    if mnemonic in {"in", "out"}:
        address = parse_imm(b if mnemonic == "in" else a)
        cell = f"io[0x{address:02X}]" if address is not None else "io[?]"
        name = names.io(address)
        cell += f" /*{name}*/" if name else ""
        return f"{a}:u8 = {cell}" if mnemonic == "in" else f"{cell} = {b}"
    if mnemonic in {"lds", "sts"}:
        address = parse_imm(b if mnemonic == "lds" else a)
        cell = f"mem[0x{address:04X}]" if address is not None else "mem[?]"
        name = names.mem(address)
        cell += f" /*{name}*/" if name else ""
        return f"{a}:u8 = {cell}" if mnemonic == "lds" else f"{cell} = {b}"
    if mnemonic in {"ld", "ldd"}:
        return f"{a}:u8 = mem[{b}]"
    if mnemonic in {"st", "std"}:
        return f"mem[{a}] = {b}"
    if mnemonic == "lpm":
        return f"{a or 'r0'}:u8 = flash[{b or 'Z'}]"
    if mnemonic == "elpm":
        return f"{a or 'r0'}:u8 = flash[RAMPZ:{b or 'Z'}]"
    if mnemonic == "push":
        return f"stack.push({a})"
    if mnemonic == "pop":
        return f"{a}:u8 = stack.pop()"
    if mnemonic in {"sbi", "cbi"}:
        name = names.io(parse_imm(a))
        return f"io[{a}]{f' /*{name}*/' if name else ''}[{b}] = {1 if mnemonic == 'sbi' else 0}"
    if mnemonic in {"sbis", "sbic"}:
        return f"skip_if io[{a}][{b}] == {1 if mnemonic == 'sbis' else 0}"
    if mnemonic in {"sbrs", "sbrc"}:
        return f"skip_if {a}[{b}] == {1 if mnemonic == 'sbrs' else 0}"
    if mnemonic == "cpse":
        return f"skip_if {a} == {b}"
    if mnemonic in _CONDITIONS:
        return f"if {_CONDITIONS[mnemonic]} goto {names.target(record_target(record))}"
    if is_restart(record):
        return "restart()"
    if mnemonic in JUMP_MNEMS:
        return f"goto {names.target(record_target(record))}"
    if mnemonic in CALL_MNEMS:
        if call_target(record) is None:
            return f"stack.reserve({names.return_bytes})"
        return f"call {names.target(record_target(record))}"
    if mnemonic == "ret":
        return "return"
    if mnemonic == "reti":
        return "return; I = 1"
    if mnemonic in {"icall", "ijmp", "eicall", "eijmp"}:
        return "indirect goto/call Z"
    if mnemonic in {"nop", "sleep", "wdr"}:
        return mnemonic
    return "?"


def _hypothesis(function: IRFunction, hypotheses: Mapping[int, str]) -> str:
    name = hypotheses.get(function.entry)
    return f" · гипотеза [AUTO]: {name}" if name else ""


def _function_header(
    function: IRFunction, program: IRProgram, names: _Names, hypotheses: Mapping[int, str]
) -> List[str]:
    records = [program.records[a] for a in function.addresses]
    role = "точка входа" if function.is_reset else ("обработчик прерывания" if function.is_isr else "функция")
    vectors = ", ".join(v.name for v in program.vectors if v.handler == function.entry)
    lines = [
        f"; {role} {function.name} @ 0x{function.entry:04X}"
        + (f" ({vectors})" if vectors else "")
        + _hypothesis(function, hypotheses)
    ]
    if function.callers:
        lines.append(";   вызывается из: " + ", ".join(names.target(a) for a in sorted(function.callers)))
    if function.callees:
        lines.append(";   вызывает: " + ", ".join(names.target(a) for a in sorted(function.callees)))
    body = set(function.addresses)
    shared = [
        other.name for entry, other in sorted(program.functions.items())
        if entry != function.entry and body.intersection(other.addresses)
    ]
    if shared:
        lines.append(";   общий код с: " + ", ".join(shared))
    loops = [
        (header, latch) for header, latch in (
            (int(loop["header"][2:], 16), int(loop["latch"][2:], 16))
            for loop in program.report.natural_loops
        ) if header in body and latch in body
    ]
    if loops:
        lines.append(";   циклы (заголовок ← замыкающий блок): " + ", ".join(
            f"{_label(function, header)} ← 0x{latch:04X}" for header, latch in loops
        ))
    reads = [r for record in records for r in record.get("register_reads", [])]
    writes = [r for record in records for r in record.get("register_writes", [])]
    lines.append(f";   регистры: читает {_reg_list(reads)}; пишет {_reg_list(writes)}")
    effects: Dict[str, Set[str]] = {}
    for record in records:
        for effect in record.get("memory_effects", []):
            access = {"read": "R", "write": "W"}.get(effect.get("access"), "RW")
            effects.setdefault(_effect_label(effect, names), set()).add(access)
    if effects:
        lines.append(";   память/периферия: " + ", ".join(
            f"{label} ({''.join(sorted(access))})" for label, access in sorted(effects.items())
        ))
    return lines


def _title_lines(program: IRProgram, kind: str, status: str) -> List[str]:
    vectors = ", ".join(
        f"{v.name}→0x{v.handler:04X}" if v.handler is not None else f"{v.name}: reti" for v in program.vectors
    )
    unresolved = program.report.unresolved_transfers
    return [
        f"; {kind} · статус: {status}",
        f"; MCU {program.mcu_type} · F_CPU {program.f_cpu} Гц · reset 0x{program.reset_address:04X}"
        + (f" · прерывания: {vectors}" if vectors else " · прерывания: нет"),
        f"; достижимо инструкций: {len(program.records)} · функций: {len(program.functions)}"
        + " · косвенные переходы: "
        + (", ".join(f"0x{a:04X} ({m})" for a, m in sorted(unresolved.items())) if unresolved else "нет"),
        "; Только код, достижимый из reset и векторов (обе стороны каждой ветви).",
        *(["; Код, куда ведут только косвенные переходы, здесь не показан."] if unresolved else []),
        *[f"; ПРОБЛЕМА: {problem}" for problem in program.problems],
        "",
    ]


def _label(function: IRFunction, address: int) -> str:
    return function.name if address == function.entry else f"L_{address:04X}"


def _label_line(function: IRFunction, address: int, program: IRProgram) -> str:
    """Метка; для общего с другой функцией кода указывает её имя."""
    other = program.functions.get(address)
    alias = f"  ; = {other.name}" if other and address != function.entry else ""
    return f"{_label(function, address)}:{alias}"


def _asm_status(function: IRFunction, program: IRProgram) -> str:
    unresolved = [a for a in function.addresses if a in program.report.unresolved_transfers]
    if unresolved:
        return "неразрешено: косвенный переход " + ", ".join(f"0x{a:04X}" for a in unresolved)
    return "инвентаризировано"


def _ir_status(function: IRFunction, issues: Mapping[int, str]) -> str:
    bad = sum(1 for address in function.addresses if address in issues)
    if bad:
        return f"частично реконструировано: не переводится инструкций — {bad}"
    return "инвентаризировано, переводится в C++; поведение не проверено"


def render_asm_skeleton(program: IRProgram, hypotheses: Optional[Mapping[int, str]] = None) -> str:
    """Инвентаризация достижимого кода по функциям."""
    names = _Names(program)
    lines = _title_lines(program, "ASM-скелет", "инвентаризировано")
    for function in sorted(program.functions.values(), key=lambda f: f.entry):
        lines.append(";" + "-" * 70)
        lines.extend(_function_header(function, program, names, hypotheses or {}))
        lines.append(f";   статус: {_asm_status(function, program)}")
        labels = program.labels_for(function) | {function.entry}
        for address in function.addresses:
            if address in labels:
                lines.append(_label_line(function, address, program))
            record = program.records[address]
            encoded = " ".join(f"{b:02x}" for b in (record.get("bytes") or []))
            text = f"{record['mnemonic']} {', '.join(record['operands'])}".strip()
            comment = []
            mnemonic = record["mnemonic"]
            if mnemonic in CALL_MNEMS or mnemonic in JUMP_MNEMS or is_branch(mnemonic):
                comment.append(f"→ {names.target(record_target(record))}")
            elif _table_targets(function, address, names):
                comment.append(_table_targets(function, address, names))
            if mnemonic in {"in", "out", "sbi", "cbi", "sbis", "sbic"} and record["operands"]:
                name = names.io(parse_imm(record["operands"][1 if mnemonic == "in" else 0]))
                if name:
                    comment.append(name)
            elif _memory_note(record, names):
                comment.append(_memory_note(record, names))
            tail = f" ; {' · '.join(comment)}" if comment else ""
            lines.append(f"    0x{address:04X}  {encoded:<11}  {text:<24}{tail}".rstrip())
        lines.append("")
    return "\n".join(lines)


def render_ir_listing(
    program: IRProgram,
    issues: Mapping[int, str],
    problems: Sequence[str] = (),
    hypotheses: Optional[Mapping[int, str]] = None,
) -> str:
    """IR по функциям: операция, флаги, память; непереводимое помечено ``!!``."""
    names = _Names(program)
    if issues or problems:
        status = f"частично реконструировано: C++ не генерируется (причин: {len(issues) + len(problems)})"
    else:
        status = "инвентаризировано, все инструкции переводятся в C++; поведение не проверено"
    lines = _title_lines(program, "IR-скелет", status)
    for problem in problems:
        if problem not in program.problems:
            lines.insert(-1, f"; ПРОБЛЕМА: {problem}")
    for address, reason in sorted(issues.items())[:40]:
        lines.insert(-1, f"; не переводится 0x{address:04X}: {reason}")
    for function in sorted(program.functions.values(), key=lambda f: f.entry):
        lines.append(f"; статус: {_ir_status(function, issues)}{_hypothesis(function, hypotheses or {})}")
        lines.append(f"function {function.name} @ 0x{function.entry:04X} {{")
        labels = program.labels_for(function)
        for address in function.addresses:
            record = program.records[address]
            if address in labels:
                lines.append(f"  {_label_line(function, address, program)}")
            flags = record.get("sreg_effects", {})
            details = []
            if flags.get("reads"):
                details.append("флаги R:" + "".join(flags["reads"]))
            if flags.get("writes"):
                details.append("флаги W:" + "".join(flags["writes"]))
            memory = _memory_note(record, names)
            if memory:
                details.append(memory)
            text = f"{record['mnemonic']} {', '.join(record['operands'])}".strip()
            operation = _table_targets(function, address, names) or describe_operation(record, names)
            line = f"    0x{address:04X}  {operation:<40} ; {text}"
            if details:
                line += f"  [{' | '.join(details)}]"
            if address in issues:
                line += f"  !! {issues[address]}"
            lines.append(line)
        lines.append("}")
        lines.append("")
    return "\n".join(lines)
