"""Программа на уровне IR: точки входа по таблице векторов и разбиение на функции.

Основа — reachability-анализ ASM без отсечения ветвей (``asm_reachability``).
Из этой же структуры строятся скелеты (``ir_listing``) и C++ (``ir_cpp_emitter``).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from core.analysis.asm_reachability import (
    AsmReachabilityReport,
    analyze_asm_reachability,
    parsed_listing,
)
from core.analysis.avr_code_pointers import (
    application_end, code_region, data_load_start, immediate_constants, prologue_returns, referenced_addresses,
)
from core.analysis.avr_jump_tables import JumpTables, find_jump_tables, parse_instructions
from core.mcu_profiles import get_mcu_profile

SKIP_MNEMS = frozenset({"cpse", "sbic", "sbis", "sbrc", "sbrs"})
RETURN_MNEMS = frozenset({"ret", "reti"})
JUMP_MNEMS = frozenset({"jmp", "rjmp"})
CALL_MNEMS = frozenset({"call", "rcall"})
INDIRECT_MNEMS = frozenset({"ijmp", "eijmp", "icall", "eicall"})
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def is_branch(mnemonic: str) -> bool:
    return mnemonic.startswith("br") and mnemonic != "break"


def record_address(record: Mapping[str, Any]) -> int:
    return int(record["address"], 16)


def record_target(record: Mapping[str, Any]) -> Optional[int]:
    value = record.get("target")
    return None if value is None else int(value, 16)


def is_restart(record: Mapping[str, Any]) -> bool:
    """Переход или вызов на адрес 0 из кода программы: программный перезапуск."""
    return (
        record["mnemonic"] in CALL_MNEMS | JUMP_MNEMS
        and record_target(record) == 0
        and record_address(record) != 0
    )


def call_target(record: Mapping[str, Any]) -> Optional[int]:
    """Цель вызова. ``rcall .+0`` (резервирование стека) и перезапуск — не вызовы функций."""
    if record["mnemonic"] not in CALL_MNEMS or is_restart(record):
        return None
    target = record_target(record)
    if target is None or target == record_address(record) + int(record["size_bytes"]):
        return None
    return target


def instruction_size_at(address: int, records: Mapping[int, Mapping[str, Any]], flash: Mapping[int, int]) -> int:
    """Длина инструкции по адресу (для пропусков ``cpse``/``sbrs`` и т.п.)."""
    record = records.get(address)
    if record is not None:
        return int(record["size_bytes"])
    low, high = flash.get(address), flash.get(address + 1)
    if low is None or high is None:
        return 2
    word = low | (high << 8)
    two_words = (word & 0xFC0F) == 0x9000 or (word & 0xFE0C) == 0x940C
    return 4 if two_words else 2


def successor_addresses(
    address: int, records: Mapping[int, Mapping[str, Any]], flash: Mapping[int, int],
    indirect: Optional[Mapping[int, List[int]]] = None,
) -> List[int]:
    """Преемники инструкции внутри функции (вызовы не раскрываются).

    ``indirect`` — ветви таблиц переходов этой функции (``IRFunction.indirect``).
    """
    record = records[address]
    mnemonic = record["mnemonic"]
    following = address + int(record["size_bytes"])
    target = record_target(record)
    if mnemonic in {"ijmp", "eijmp"}:
        return list((indirect or {}).get(address, ()))
    if mnemonic in RETURN_MNEMS or is_restart(record):
        return []
    if mnemonic in JUMP_MNEMS:
        return [] if target is None else [target]
    if is_branch(mnemonic):
        return [following] if target is None else [target, following]
    if mnemonic in SKIP_MNEMS:
        return [following, following + instruction_size_at(following, records, flash)]
    return [following]


@dataclass
class IRFunction:
    entry: int
    name: str
    addresses: List[int]
    callees: Set[int] = field(default_factory=set)
    callers: Set[int] = field(default_factory=set)
    is_isr: bool = False
    is_reset: bool = False
    indirect: Dict[int, List[int]] = field(default_factory=dict)    # ijmp/eijmp -> ветви switch
    tail_calls: Dict[int, List[int]] = field(default_factory=dict)  # ijmp/eijmp -> конструкторы


@dataclass
class IRVector:
    number: int
    name: str
    address: int
    handler: Optional[int]  # None — в таблице стоит пустой reti


@dataclass
class IRProgram:
    mcu_type: str
    f_cpu: int
    reset_address: int
    table_end: int
    vectors: List[IRVector]
    report: AsmReachabilityReport
    records: Dict[int, Dict[str, Any]]
    functions: Dict[int, IRFunction]
    flash: Dict[int, int]
    problems: List[str]
    tables: JumpTables = field(default_factory=JumpTables)
    # Значение указателя (байтовый адрес) -> функция, которую вызовет icall/ijmp.
    indirect_targets: Dict[int, int] = field(default_factory=dict)

    def has_indirect(self, function: IRFunction) -> bool:
        """В функции есть вызов или переход по указателю (не таблица переходов)."""
        return any(
            self.records[a]["mnemonic"] in INDIRECT_MNEMS
            and a not in function.indirect and a not in function.tail_calls
            for a in function.addresses
        )

    def callees_of(self, entry: int) -> Set[int]:
        """Прямые вызовы функции и, если есть вызовы по указателю, все их цели."""
        function = self.functions[entry]
        indirect = set(self.indirect_targets.values()) if self.has_indirect(function) else set()
        return function.callees | indirect

    def labels_for(self, function: IRFunction) -> Set[int]:
        """Адреса внутри функции, на которые есть переход (нужны метки)."""
        labels: Set[int] = set()
        body = set(function.addresses)
        for index, address in enumerate(function.addresses):
            following = function.addresses[index + 1] if index + 1 < len(function.addresses) else None
            for successor in successor_addresses(address, self.records, self.flash, function.indirect):
                is_fallthrough = successor == following == address + int(self.records[address]["size_bytes"])
                if successor in body and not is_fallthrough:
                    labels.add(successor)
        if function.addresses and function.addresses[0] != function.entry:
            labels.add(function.entry)
        return labels


def _function_body(
    records: Mapping[int, Mapping[str, Any]], flash: Mapping[int, int], entry: int, tables: JumpTables
) -> Tuple[List[int], Dict[int, List[int]]]:
    """Адреса функции и ветви её таблиц переходов: цели зависят от того, какие switch в ней есть."""
    seen: Set[int] = set()
    indirect: Dict[int, Set[int]] = {}
    pending = [entry]
    while pending:
        address = pending.pop()
        if address in seen or address not in records:
            continue
        seen.add(address)
        pending.extend(successor_addresses(address, records, flash))
        if address in tables.sites:
            jump, cases = tables.sites[address]
            indirect.setdefault(jump, set()).update(cases)
            pending.extend(cases)
    return sorted(seen), {jump: sorted(cases) for jump, cases in indirect.items()}


def _register_prologue_returns(insns, tables: JumpTables) -> None:
    """``-mcall-prologues``: ``ijmp`` в конце ``__prologue_saves__`` возвращается к вызвавшему.

    Для каждой функции это таблица из одной ветви: адрес сразу после ее ``jmp``.
    """
    for target, constant in prologue_returns(insns, immediate_constants(insns)).items():
        jump_at = max(constant.low_at, constant.high_at) + 2
        address = insns[jump_at].target
        while address in insns and insns[address].mnemonic not in INDIRECT_MNEMS | RETURN_MNEMS:
            address += insns[address].size
        if address in insns and insns[address].mnemonic in ("ijmp", "eijmp"):
            tables.sites[jump_at] = (address, [target])


def _indirect_targets(insns, flash, records, reset: int, table_end: int, flash_size: int, tables) -> Dict[int, int]:
    """Кандидаты для ``icall``: значение указателя -> вызываемая функция.

    Это адреса функций, встречающиеся в данных или в ``ldi``; трамплин ``jmp``
    перед reset заменяется функцией, на которую он ведёт.
    """
    end = application_end(flash, records, flash_size)[0]
    data_load, load_refs = data_load_start(insns, table_end, flash_size)
    code = code_region(insns, reset, data_load or end)
    symbolic = set(load_refs) | {c.low_at for c in prologue_returns(code, immediate_constants(code)).values()}
    symbolic |= {c.low_at for c in immediate_constants(code) if code[c.low_at].mnemonic == "subi"}
    referenced = referenced_addresses(
        code, {a: v for a, v in flash.items() if a < end},
        {a: int(r["size_bytes"]) for a, r in records.items()}, table_end, reset, symbolic=symbolic,
        symbolic_words=tables.words,
    )
    targets = {}
    for value in referenced.functions:
        insn = insns.get(value)
        callee = insn.target if value < reset and insn is not None and insn.mnemonic == "jmp" else value
        if callee is not None and callee > reset:
            targets[value] = callee
    return targets


def _recursive_functions(functions: Mapping[int, IRFunction]) -> Set[int]:
    state: Dict[int, int] = {}
    cyclic: Set[int] = set()
    for root in functions:
        if state.get(root):
            continue
        state[root] = 1
        stack = [(root, iter(sorted(functions[root].callees)))]
        while stack:
            entry, callees = stack[-1]
            child = next(callees, None)
            if child is None:
                state[entry] = 2
                stack.pop()
                continue
            if child not in functions:
                continue
            if state.get(child) == 1:
                cyclic.add(child)
            elif not state.get(child):
                state[child] = 1
                stack.append((child, iter(sorted(functions[child].callees))))
    return cyclic


def build_ir_program(
    raw_asm: str,
    *,
    mcu_type: str,
    f_cpu: int,
    function_names: Optional[Mapping[int, str]] = None,
) -> IRProgram:
    """Разбирает ASM AVR от вектора reset и обработчиков прерываний и делит код на функции."""
    profile = get_mcu_profile(mcu_type) or {}
    if str(profile.get("architecture", "")).lower() != "avr":
        raise ValueError("IR строится только для AVR.")
    if not (raw_asm or "").strip():
        raise ValueError("Нет ASM: сначала дизассемблируйте прошивку.")
    vector_table = {int(key): str(value) for key, value in (profile.get("vectors") or {}).items()}
    ordered_vectors = sorted(vector_table)
    vector_size = ordered_vectors[1] if len(ordered_vectors) > 1 else 2
    problems: List[str] = []

    flash = dict(parsed_listing(raw_asm, mcu_type, int(f_cpu))[1])
    insns = parse_instructions(raw_asm, mcu_type, f_cpu)
    tables = find_jump_tables(insns, flash)
    _register_prologue_returns(insns, tables)

    def analyze(entries: List[int]) -> AsmReachabilityReport:
        return analyze_asm_reachability(
            raw_asm, entries, mcu_type=mcu_type, f_cpu=f_cpu, prune_constant_branches=False,
            table_targets=tables.edges(), table_jumps=tables.covered_jumps(),
        )

    probe = {record_address(r): r for r in analyze(ordered_vectors or [0]).instruction_records}
    reset, table_end = 0, 0
    first = probe.get(0)
    if first is None:
        problems.append("По адресу 0x0000 нет инструкции: точка входа неизвестна.")
    elif first["mnemonic"] in JUMP_MNEMS and (record_target(first) or 0) > 0:
        reset = record_target(first) or 0
        table_end = max(ordered_vectors) + vector_size if ordered_vectors else 0
        table_end = min(table_end, reset)

    def is_bad_interrupt(address: int) -> bool:
        record = probe.get(address)
        return record is not None and record["mnemonic"] in JUMP_MNEMS and record_target(record) == 0

    vectors: List[IRVector] = []
    for address in ordered_vectors:
        record = probe.get(address)
        if not 0 < address < table_end or record is None:
            continue
        number, name = address // vector_size, vector_table[address]
        if record["mnemonic"] == "reti":
            vectors.append(IRVector(number, name, address, None))
        elif record["mnemonic"] in JUMP_MNEMS:
            handler = record_target(record)
            if handler is None:
                problems.append(f"Вектор {name}: цель перехода не определена.")
            elif handler != 0 and not is_bad_interrupt(handler):
                vectors.append(IRVector(number, name, address, handler))
        else:
            problems.append(f"Вектор {name}: вместо перехода стоит {record['mnemonic']}.")

    handlers = [v.handler for v in vectors if v.handler is not None]
    report = analyze([reset, *handlers])
    records = {record_address(r): r for r in report.instruction_records}
    indirect_targets: Dict[int, int] = {}
    covered = tables.covered_jumps()
    if any(r["mnemonic"] in INDIRECT_MNEMS and a not in covered for a, r in records.items()):
        indirect_targets = _indirect_targets(
            insns, flash, records, reset, table_end, int(profile.get("flash_size", 0)), tables,
        )
        report = analyze([reset, *handlers, *sorted(set(indirect_targets.values()))])
        records = {record_address(r): r for r in report.instruction_records}
        # Обычная функция не кончается reti: такой «кандидат» — кусок обработчика.
        indirect_targets = {
            value: callee for value, callee in indirect_targets.items()
            if all(records[a]["mnemonic"] != "reti" for a in _function_body(records, flash, callee, tables)[0])
        }
    for root in [reset, *handlers]:
        if root not in records:
            problems.append(f"Точка входа 0x{root:04X} не является инструкцией ASM.")

    # Функции — только то, что вызывается из reset и обработчиков (транзитивно).
    provided = {int(k): str(v) for k, v in (function_names or {}).items()}
    functions: Dict[int, IRFunction] = {}
    used_names: Set[str] = set()
    pending = [reset, *handlers, *sorted(set(indirect_targets.values()))]
    while pending:
        entry = pending.pop(0)
        if entry in functions or entry not in records:
            continue
        fallback = "reset_handler" if entry == reset else report.function_names.get(entry, f"sub_{entry:04x}")
        name = provided.get(entry) or fallback
        if not _IDENT_RE.match(name):
            name = fallback if _IDENT_RE.match(fallback) else f"sub_{entry:04x}"
        if name in used_names:
            name = f"{name}_{entry:04x}"
        used_names.add(name)
        addresses, indirect = _function_body(records, flash, entry, tables)
        function = IRFunction(
            entry, name, addresses, is_isr=entry in handlers, is_reset=entry == reset, indirect=indirect,
        )
        functions[entry] = function
        function.callees.update(t for t in (call_target(records[a]) for a in function.addresses) if t is not None)
        jump = tables.entries.get(entry)  # функция __tablejump2__: переход на конструктор
        if jump in function.addresses:
            targets = sorted({t for start, ctors in tables.calls.values() if start == entry for t in ctors})
            if targets:
                function.tail_calls[jump] = targets
                function.callees.update(targets)
        pending.extend(sorted(function.callees))
    for function in functions.values():
        for target in function.callees:
            if target in functions:
                functions[target].callers.add(function.entry)
    recursive = _recursive_functions(functions)
    if recursive:
        names = ", ".join(sorted(functions[e].name for e in recursive))
        problems.append(f"Рекурсивные вызовы не поддерживаются: {names}.")

    return IRProgram(
        mcu_type=mcu_type, f_cpu=int(f_cpu), reset_address=reset, table_end=table_end, vectors=vectors,
        report=report, records=records, functions=functions, flash=flash, problems=problems, tables=tables,
        indirect_targets={v: c for v, c in indirect_targets.items() if c in functions},
    )
