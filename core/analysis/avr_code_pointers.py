"""Числа прошивки, которые могут быть адресами flash.

Функция, вызываемая только по указателю (виртуальные методы, ``attachInterrupt``,
таблицы функций), не видна обходу прямых вызовов. Её словный адрес лежит в flash
(PROGMEM или образ ``.data``) или загружается парой ``ldi``. Отличить такое число
от обычной константы по байтам нельзя, поэтому всё найденное — кандидаты: лишняя
цель ``icall`` только добавляет ветвь диспетчера, а лишнее закрепление адреса в
точном варианте только ограничивает правку.
"""
from __future__ import annotations

from typing import Container, Dict, Iterable, List, Mapping, NamedTuple, Optional, Set, Tuple

from core.analysis.avr_jump_tables import Instruction, previous_address
from core.analysis.dataflow import parse_imm, parse_reg

_NO_FALL = frozenset({"ret", "reti", "jmp", "rjmp", "ijmp", "eijmp"})
_FLOW_END = frozenset({"call", "rcall", "icall", "eicall", "ijmp", "eijmp", "jmp", "rjmp", "ret", "reti"})
_PAIR_GAP = 3  # столько других инструкций может стоять между двумя ldi одного адреса
_MAX_BOOT_SECTION = 8192  # самая большая загрузочная секция классических AVR
_BOOT_GAP = 256           # столько 0xFF отделяет загрузчик от программы


def application_end(
    flash: Mapping[int, int], code_addresses: Iterable[int], flash_size: int,
) -> Tuple[int, Optional[int]]:
    """Конец программы и начало отдельного загрузчика в верхней части flash."""
    used = sorted(a for a, v in flash.items() if v != 0xFF)
    if not used:
        return 0, None
    floor = flash_size - _MAX_BOOT_SECTION
    previous = None
    for address in used:
        if address >= floor and previous is not None and address - previous > _BOOT_GAP:
            if not any(a >= address for a in code_addresses):
                return previous + 1, address
            break
        previous = address
    return used[-1] + 1, None


def data_load_start(
    insns: Mapping[int, Instruction], table_end: int, flash_size: int,
) -> Tuple[Optional[int], Dict[int, str]]:
    """Начало образа ``.data`` и {``ldi`` в ``__do_copy_data``: "lo8", "hi8" или "hh8"}."""
    order = sorted(insns)
    for index, address in enumerate(order):
        insn = insns[address]
        if insn.mnemonic not in ("lpm", "elpm") or insn.operands[:1] != ("r0",):
            continue
        following = insns.get(address + 2)
        if following is None or following.mnemonic != "st" or following.operands[0].upper() != "X+":
            continue
        parts: Dict[str, Tuple[int, int]] = {}
        for previous in reversed(order[max(0, index - 10):index]):
            item = insns[previous]
            if item.mnemonic != "ldi":
                continue
            key = {30: "lo8", 31: "hi8", 16: "hh8"}.get(parse_reg(item.operands[0]))
            if key and key not in parts:
                parts[key] = (previous, parse_imm(item.operands[1]) & 0xFF)
        if "lo8" not in parts or "hi8" not in parts:
            continue
        load = parts["lo8"][1] | parts["hi8"][1] << 8
        if "hh8" in parts and insn.mnemonic == "elpm":
            load |= parts["hh8"][1] << 16
        else:
            parts.pop("hh8", None)
        if table_end <= load <= flash_size:
            return load, {a: kind for kind, (a, _) in parts.items()}
    return None, {}


def code_region(insns: Mapping[int, Instruction], reset: int, end: int) -> Dict[int, Instruction]:
    """Инструкции кода: от ``reset`` до ``end`` и трамплины ``jmp`` перед ним (ниже — PROGMEM)."""
    return {a: i for a, i in insns.items()
            if reset <= a < end or a < reset and i.mnemonic == "jmp" and (i.target or 0) >= reset}


def call_targets(insns: Mapping[int, Instruction]) -> Set[int]:
    return {i.target for i in insns.values() if i.mnemonic in ("call", "rcall") and i.target is not None}


def function_starts(insns: Mapping[int, Instruction], reachable: Container[int], low: int) -> Set[int]:
    """Инструкции не ниже ``low``, с которых может начинаться функция.

    Это цель вызова, инструкция после ``ret``/перехода или начало кода, до
    которого обход не дошёл. Цель условного перехода — метка внутри функции.
    """
    calls = call_targets(insns)
    branches = {i.target for i in insns.values() if i.mnemonic.startswith("br") and i.mnemonic != "break"}
    starts = {a for a in calls if a >= low and a in insns}
    for address in insns:
        if address < low or address in branches:
            continue
        previous = previous_address(insns, address)
        if (previous is None or insns[previous].mnemonic in _NO_FALL
                or address not in reachable and previous in reachable):
            starts.add(address)
    return starts


class Constant(NamedTuple):
    """16-битное значение, собранное из двух инструкций с непосредственным операндом."""

    low_at: int     # инструкция младшего байта
    high_at: int    # инструкция старшего байта
    register: int   # младший регистр пары
    value: int
    use: str        # "flash" (lpm по Z), "ram" (указатель на данные) или "" (не видно)


def _pointer_use(insns: Mapping[int, Instruction], address: int) -> str:
    """Как читается Z после его загрузки по адресу ``address``."""
    for _ in range(10):
        insn = insns.get(address)
        if insn is None or insn.mnemonic in _FLOW_END:
            break
        if insn.mnemonic in ("lpm", "elpm"):
            return "flash"
        if insn.mnemonic in ("ld", "ldd", "st", "std") and any(o.upper().startswith("Z") for o in insn.operands):
            return "ram"
        address += insn.size
    return ""


def immediate_constants(insns: Mapping[int, Instruction]) -> List[Constant]:
    """Пары ``ldi``/``ldi`` и ``subi``/``sbci`` (прибавление адреса) в соседние регистры."""
    constants = []
    for address in sorted(insns):
        first = insns[address]
        if first.mnemonic not in ("ldi", "subi"):
            continue
        register = parse_reg(first.operands[0])
        if register is None or first.mnemonic == "subi" and register % 2:
            continue
        partner_mnemonic = "ldi" if first.mnemonic == "ldi" else "sbci"
        partner, current = None, address + first.size
        for _ in range(_PAIR_GAP + 1):
            insn = insns.get(current)
            if insn is None or insn.mnemonic in _FLOW_END:
                break
            written = parse_reg(insn.operands[0]) if insn.operands else None
            if insn.mnemonic == partner_mnemonic and written == register ^ 1:
                partner = current
                break
            if written == register:
                break
            current += insn.size
        if partner is None:
            continue
        low_at, high_at = (address, partner) if register % 2 == 0 else (partner, address)
        low, high = (parse_imm(insns[a].operands[1]) for a in (low_at, high_at))
        if low is None or high is None:
            continue
        value = (low & 0xFF) | (high & 0xFF) << 8
        if first.mnemonic == "subi":
            value = -value & 0xFFFF
        low_register = register & ~1
        use = ""
        if low_register in (26, 28):
            use = "ram"
        elif low_register == 30:
            use = _pointer_use(insns, max(address, partner) + 2)
        constants.append(Constant(low_at, high_at, low_register, value, use))
    return constants


def prologue_returns(insns: Mapping[int, Instruction], constants: List[Constant]) -> Dict[int, Constant]:
    """``-mcall-prologues``: ``ldi r30/r31`` с адресом возврата перед ``jmp __prologue_saves__``.

    Возвращает {адрес возврата: пара ``ldi``} — это точно адрес кода, а не число.
    """
    result = {}
    for constant in constants:
        jump_at = max(constant.low_at, constant.high_at) + 2
        jump = insns.get(jump_at)
        if (constant.register == 30 and jump is not None and jump.mnemonic in ("jmp", "rjmp")
                and insns[constant.low_at].mnemonic == "ldi" and constant.value * 2 == jump_at + jump.size):
            result[jump_at + jump.size] = constant
    return result


def data_words(flash: Mapping[int, int], code_bytes: Container[int], low: int) -> Dict[int, int]:
    """{адрес: значение} всех 16-битных слов вне кода, в любом смещении."""
    words = {}
    for address, byte in flash.items():
        if address < low or address in code_bytes or address + 1 in code_bytes:
            continue
        high = flash.get(address + 1)
        if high is not None:
            words[address] = byte | high << 8
    return words


def _string_starts_at(flash: Mapping[int, int], address: int) -> bool:
    """Непустая строка с завершающим нулём, перед которой тоже нуль (конец предыдущей)."""
    if flash.get(address - 1) != 0:
        return False
    text = bytearray()
    while len(text) < 512:
        byte = flash.get(address + len(text))
        if byte is None:
            return False
        if byte == 0:
            break
        text.append(byte)
    try:
        return bool(text) and all(c.isprintable() or c in "\t\r\n" for c in text.decode("utf-8"))
    except UnicodeDecodeError:
        return False


class Referenced(NamedTuple):
    functions: Set[int]  # начала функций, адрес которых может встречаться числом
    data: Set[int]       # начала таблиц и строк PROGMEM, на которые указывает число


def referenced_addresses(
    insns: Mapping[int, Instruction], flash: Mapping[int, int], reachable: Mapping[int, int],
    table_end: int, reset: int, symbolic: Container[int] = (), computed_jumps: bool = False,
    map_base: int = 0, symbolic_words: Container[int] = (),
) -> Referenced:
    """Что в прошивке может быть адресом.

    ``insns`` — инструкции кода (без PROGMEM), ``reachable`` — {адрес: длина} тех
    из них, что найдены обходом; ``symbolic`` и ``symbolic_words`` — инструкции и
    слова таблиц переходов, уже записанные метками; ``computed_jumps`` — остался нераспознанный ``ijmp``, поэтому
    целью может быть любая инструкция. PROGMEM и трамплины лежат между векторами и
    ``reset``, код — от ``reset``. ``map_base`` — где flash видна в пространстве данных
    (AVRxt): тогда данные после кода тоже адресуются числами, в том числе через X и Y.
    """
    starts = function_starts(insns, reachable, table_end)
    # Указатели лежат только в данных: код, не найденный обходом, не в счёт.
    code_bytes = {a + i for a, insn in insns.items() for i in range(insn.size)}
    words = {value for address, value in data_words(flash, code_bytes, table_end).items()
             if not any(address + shift in symbolic_words for shift in (-1, 0, 1))}
    numbers, flash_pointers = set(words), set()
    for constant in immediate_constants(insns):
        if constant.low_at in symbolic or constant.use == "ram":
            continue
        if constant.use == "flash" or insns[constant.low_at].mnemonic == "subi":
            flash_pointers.add(constant.value)
        else:
            numbers.add(constant.value)
    functions = {v * 2 for v in numbers if v * 2 in starts
                 and (v * 2 >= reset or insns[v * 2].mnemonic == "jmp")}
    if computed_jumps:
        functions.update(v * 2 for v in words if v * 2 >= reset and v * 2 in insns)
    data = {v for v in flash_pointers if table_end < v < reset}
    data.update(v for v in numbers if table_end < v < reset and _string_starts_at(flash, v))
    if map_base:
        mapped = words | {c.value for c in immediate_constants(insns) if c.low_at not in symbolic}
        data.update(v - map_base for v in mapped
                    if table_end < v - map_base and v - map_base in flash and v - map_base not in code_bytes)
    return Referenced(functions, data)
