"""Таблицы переходов avr-gcc: ``switch`` и конструкторы через ``__tablejump2__``.

Код берёт номер ветви, проверяет границу, прибавляет начало таблицы и переходит
в ``__tablejump2__`` из libgcc (или в такую же развёрнутую последовательность):
она удваивает номер, читает из flash словный адрес и переходит по нему
(``ijmp``, на МК с EIND — ``eijmp``). Начало и длина таблицы видны по константам
этого кода, поэтому цели находятся без выполнения прошивки. Используется списком
пинов (``pin_explorer``) и переводом в C++ (``ir_program``).
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Dict, List, Mapping, NamedTuple, Optional, Set, Tuple

from core.analysis.asm_reachability import parsed_listing
from core.analysis.dataflow import parse_imm, parse_reg, resolve_branch_target

_TWO_WORDS = {"call", "jmp", "lds", "sts"}
_MAX_CASES = 512


class Instruction(NamedTuple):
    mnemonic: str
    operands: Tuple[str, ...]
    size: int
    target: Optional[int]


def parse_instructions(raw_asm: str, mcu_type: str, f_cpu: int) -> Dict[int, Instruction]:
    """Все инструкции листинга по байтовым адресам, в том числе недостижимые."""
    ctx, _ = parsed_listing(raw_asm, mcu_type, int(f_cpu))
    labels = {name: int(address, 16) for name, address in ctx.label_to_addr.items()
              if str(address).lower().startswith("0x")}
    result: Dict[int, Instruction] = {}
    for item in ctx.instructions:
        if item.is_raw:
            continue
        mnemonic = item.mnemonic.lower()
        target = None
        if mnemonic in ("jmp", "rjmp", "call", "rcall") or mnemonic.startswith("br"):
            jump = replace(item, operands=item.operands[1:]) if mnemonic in ("brbs", "brbc") else item
            target = resolve_branch_target(jump, labels)
        result.setdefault(int(item.addr), Instruction(
            mnemonic, tuple(item.operands), 4 if mnemonic in _TWO_WORDS else 2, target))
    return result


def previous_address(insns: Mapping[int, Instruction], address: int) -> Optional[int]:
    for size in (2, 4):
        insn = insns.get(address - size)
        if insn is not None and insn.size == size:
            return address - size
    return None


def _preceding(insns: Mapping[int, Instruction], address: int, count: int) -> List[Instruction]:
    """До ``count`` инструкций перед ``address``, ближайшая первой."""
    result: List[Instruction] = []
    while len(result) < count:
        address = previous_address(insns, address)
        if address is None:
            break
        result.append(insns[address])
    return result


def is_trampoline(insns: Mapping[int, Instruction], start: int, jump: int) -> bool:
    """От ``start`` до перехода ``jump`` только вычисление адреса: это ещё не сама цель."""
    return 0 <= jump - start <= 16 and all(
        insns[a].mnemonic in ("add", "adc", "lsl", "rol", "lpm", "elpm", "out", "mov", "movw", "ijmp", "eijmp")
        # на ATmega1280 третий байт адреса таблицы собирается в r0
        or insns[a].mnemonic in ("eor", "clr") and parse_reg(insns[a].operands[0]) == 0
        for a in range(start, jump + 1, 2) if a in insns)


def table_jump(insns: Mapping[int, Instruction], start: int) -> Optional[int]:
    """Адрес ``ijmp``/``eijmp``, если по ``start`` — ``__tablejump2__``: номер в Z удваивается,
    по нему из flash читается адрес."""
    first = insns.get(start)
    if first is None or first.mnemonic not in ("lsl", "add") or parse_reg(first.operands[0]) != 30:
        return None
    for address in range(start + 2, start + 18, 2):
        insn = insns.get(address)
        if insn is None:
            return None
        if insn.mnemonic in ("ijmp", "eijmp"):
            return address if is_trampoline(insns, start, address) else None
    return None


def table_jump_before(insns: Mapping[int, Instruction], jump: int) -> Optional[int]:
    """Начало развёрнутой в функции таблицы переходов, которая кончается переходом ``jump``."""
    starts = [a for a in range(jump - 16, jump, 2) if table_jump(insns, a) == jump]
    return starts[0] if starts else None


def _entries(insns: Mapping[int, Instruction], flash: Mapping[int, int], first_word: int,
             count: int, words: Optional[Dict[int, int]] = None) -> List[int]:
    """Цели ``count`` записей таблицы (словные адреса); пусто, если хоть одна ведёт не в код.

    В ``words`` складываются сами записи: {байтовый адрес в таблице: цель}.
    """
    targets = {}
    for entry in range(first_word * 2, (first_word + count) * 2, 2):
        low, high = flash.get(entry), flash.get(entry + 1)
        if low is None or high is None or (low | high << 8) * 2 not in insns:
            return []
        targets[entry] = (low | high << 8) * 2
    if words is not None:
        words.update(targets)
    return sorted(set(targets.values()))


def switch_targets(
    insns: Mapping[int, Instruction], flash: Mapping[int, int], site: int,
    words: Optional[Dict[int, int]] = None,
) -> List[int]:
    """Цели ``switch``, переходящего в таблицу по адресу ``site``.

    ``site`` — ``jmp __tablejump2__`` или начало развёрнутой последовательности.
    Перед ним стоят проверка границы (``cpi``/``cpc`` и ветвление) и ``subi``/``sbci``,
    прибавляющие начало таблицы. Пусто, если такого кода нет.
    """
    previous = _preceding(insns, site, 12)
    offsets: Dict[int, int] = {}  # регистр -> вычитаемая константа
    high, index, i = 0, 30, 0     # high — третий байт номера (r24) на AVR с EIND
    for i, insn in enumerate(previous):
        m, ops = insn.mnemonic, insn.operands
        d = parse_reg(ops[0]) if ops else None
        if m in ("subi", "sbci") and d in (24, 30, 31) and d not in offsets:
            offsets[d] = parse_imm(ops[1])
        elif m == "ldi" and d in (24, 31):
            high = parse_imm(ops[1]) if d == 24 else high
        elif not (m in ("eor", "clr") and d in (24, 31)):
            if m in ("mov", "movw") and d == 30:
                index, i = parse_reg(ops[1]), i + 1
            break
    if offsets.get(30) is None or offsets.get(31) is None:
        return []
    rest = previous[i:]
    # A distant default arm uses a four-byte JMP rather than RJMP between
    # the range-check branch and the start of the table-index calculation.
    # Only skip it if the conditional branch *provably* lands at that start.
    case_at = site - sum(insn.size for insn in previous[:i])
    if (len(rest) >= 2 and rest[0].mnemonic == "jmp" and rest[0].target is not None
            and rest[0].target != case_at and rest[1].mnemonic in ("brcs", "brlo", "brcc", "brsh")
            and rest[1].target == case_at):
        rest = rest[1:]
    checked = False
    while rest and rest[0].mnemonic in ("rjmp", "brcc", "brsh", "brcs", "brlo"):
        checked = checked or rest[0].mnemonic != "rjmp"
        rest = rest[1:]
    limit, carried = None, None  # carried — регистр старшего байта границы
    for insn in rest[:4]:
        m, ops = insn.mnemonic, insn.operands
        d = parse_reg(ops[0]) if ops else None
        if m == "cpc" and d == index + 1:
            carried = parse_reg(ops[1])
        elif m == "cpi" and d == index:
            limit = parse_imm(ops[1])
            break
        elif m == "cp" and d == index:
            # GCC uses `ldi bound, N; cp index, bound; cpc high, r1`
            # when the low index lives below r16 (CPI cannot address it).
            # Accept only a nearby, explicit immediate assignment to the
            # compared register; an unknown register value is not a bound.
            bound = parse_reg(ops[1])
            prior = rest[rest.index(insn) + 1:]
            if (bound is not None and bound not in (index, index + 1) and prior
                    and prior[0].mnemonic == "ldi" and parse_reg(prior[0].operands[0]) == bound):
                limit = parse_imm(prior[0].operands[1])
            break
    if carried not in (None, 1):
        byte = next((parse_imm(x.operands[1]) for x in rest[:5]
                     if x.mnemonic == "ldi" and parse_reg(x.operands[0]) == carried), None)
        limit = None if byte is None or limit is None else limit | byte << 8
    if not checked or not limit or limit > _MAX_CASES:
        return []
    wide = 24 in offsets  # номер слова таблицы 24-битный
    start = ((high or 0) << 16 if wide else 0) - (
        offsets[30] | offsets[31] << 8 | (offsets[24] or 0) << 16 if wide else offsets[30] | offsets[31] << 8)
    start &= 0xFFFFFF if wide else 0xFFFF
    return _entries(insns, flash, start, limit, words)


def constructor_targets(
    insns: Mapping[int, Instruction], flash: Mapping[int, int], site: int,
    words: Optional[Dict[int, int]] = None,
) -> List[int]:
    """Конструкторы глобальных объектов: ``call __tablejump2__`` по адресу ``site`` в цикле
    ``__do_global_ctors``, где Z идёт по словным адресам от ``__ctors_end`` вниз до
    ``__ctors_start``. Пусто, если код не похож на этот цикл.
    """
    before = _preceding(insns, site, 12)
    after, address = [], site + insns[site].size
    while len(after) < 5 and address in insns:
        after.append(insns[address])
        address += insns[address].size

    def pairs(items) -> List[Tuple[str, Optional[int], Optional[int]]]:
        result = []
        for insn in items:
            ops = insn.operands
            d = parse_reg(ops[0]) if ops else None
            source = None
            if len(ops) > 1:
                source = parse_reg(ops[1]) if parse_reg(ops[1]) is not None else parse_imm(ops[1])
            result.append((insn.mnemonic, d, source))
        return result

    before, after = pairs(before), pairs(after)
    constants = {d: value for m, d, value in reversed(before) if m == "ldi"}
    if not before or before[0] != ("movw", 30, 28) or ("sbiw", 28, 1) not in before[:4]:
        return []
    wide = ("mov", 24, 16) in before[:4]
    if len(after) < 3 or after[0][:2] != ("cpi", 28) or after[1][:2] != ("cpc", 29):
        return []
    start = after[0][2], constants.get(after[1][2])
    end = constants.get(28), constants.get(29)
    if None in start or None in end:
        return []
    first, last = start[0] | start[1] << 8, end[0] | end[1] << 8
    if wide:
        if len(after) < 4 or after[2][:2] != ("ldi", 24) or after[3] != ("cpc", 16, 24) or constants.get(16) is None:
            return []
        first |= after[2][2] << 16
        last |= constants[16] << 16
    if not 0 < last - first <= _MAX_CASES:
        return []
    return _entries(insns, flash, first, last - first, words)


@dataclass
class JumpTables:
    """Все таблицы переходов программы."""

    sites: Dict[int, Tuple[int, List[int]]] = field(default_factory=dict)  # переход switch -> (ijmp, ветви)
    calls: Dict[int, Tuple[int, List[int]]] = field(default_factory=dict)  # call -> (начало таблицы, конструкторы)
    entries: Dict[int, int] = field(default_factory=dict)      # начало __tablejump2__ -> его ijmp/eijmp
    unresolved: Dict[int, int] = field(default_factory=dict)   # переход или вызов без целей -> ijmp
    words: Dict[int, int] = field(default_factory=dict)        # запись таблицы во flash -> цель

    def edges(self) -> Dict[int, List[int]]:
        """Дополнительные цели инструкций для анализа достижимости."""
        return {**{site: cases for site, (_, cases) in self.sites.items()},
                **{site: targets for site, (_, targets) in self.calls.items()}}

    def covered_jumps(self) -> Set[int]:
        """``ijmp``/``eijmp``, у которых известны цели всех ведущих в них переходов."""
        covered = {jump for jump, _ in self.sites.values()}
        covered.update(self.entries[start] for start, _ in self.calls.values())
        return covered - set(self.unresolved.values())


def find_jump_tables(insns: Mapping[int, Instruction], flash: Mapping[int, int]) -> JumpTables:
    tables = JumpTables()
    for address, insn in insns.items():
        if insn.mnemonic not in ("jmp", "rjmp", "call", "rcall") or insn.target is None:
            continue
        jump = table_jump(insns, insn.target)
        if jump is None:
            continue
        tables.entries[insn.target] = jump
        if insn.mnemonic.endswith("jmp"):
            targets = switch_targets(insns, flash, address, tables.words)
            if targets:
                tables.sites[address] = (jump, targets)
        else:
            targets = constructor_targets(insns, flash, address, tables.words)
            if targets:
                tables.calls[address] = (insn.target, targets)
        if not targets:
            tables.unresolved[address] = jump
    shared = set(tables.entries.values())
    for address, insn in insns.items():
        if insn.mnemonic in ("ijmp", "eijmp") and address not in shared:
            start = table_jump_before(insns, address)  # таблица, развёрнутая прямо в функции
            targets = [] if start is None else switch_targets(insns, flash, start, tables.words)
            if targets:
                tables.sites[address] = (address, targets)
    return tables
