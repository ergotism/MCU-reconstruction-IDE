"""Символьное исполнение AVR для поиска пинов (отчёт строит ``pin_usage``).

Код исполняется от reset и обработчиков прерываний. Известные байты вычисляются
точно (в том числе таблицы пинов Arduino во flash, поэтому находятся и встроенные
компилятором ``pinMode``/``digitalWrite``). Значения входов, таймеров и принятых
данных неизвестны: тогда проверяются обе ветви. Результат — события вида
«бит порта записан» или «пин выбран неизвестным номером» с местами в коде.
"""
from __future__ import annotations

from typing import Callable, Dict, List, NamedTuple, Optional, Set, Tuple, Union

from core.analysis.avr_jump_tables import (
    Instruction, is_trampoline, previous_address, switch_targets, table_jump, table_jump_before,
)
from core.analysis.avr_semantics import execute_alu
from core.analysis.dataflow import parse_disp_operand, parse_imm, parse_ptr_operand, parse_reg

_ADMUX, _ADCSRB, _ADCSRA, SPCR, TWCR = 0x7C, 0x7B, 0x7A, 0x4C, 0xBC
EIMSK, PCICR = 0x3D, 0x68
_SPL, _SPH, _SREG, _RAMPZ, _EIND = 0x5D, 0x5E, 0x5F, 0x5B, 0x5C


class Peripherals(NamedTuple):
    """Выводы аппаратных блоков семейства AVR; регистры — адреса в памяти данных."""
    pwm: Dict[int, tuple]    # TCCRnA -> ((бит COMnx, порт, бит порта), ...)
    uarts: tuple             # (UCSRnB, вывод RX, вывод TX)
    spi: tuple               # выводы SS, MOSI, MISO, SCK
    i2c: tuple               # выводы SDA, SCL
    extint: tuple            # выводы INT0, INT1, ...
    pcint: Dict[int, tuple]  # PCMSKn -> (бит PCIEn, выводы битов маски 0..7)
    adc: tuple               # вывод каждого канала; старше 8 каналов — бит MUX5 в ADCSRB


def _port(letter: str, bits=range(8)) -> tuple:
    return tuple((letter, bit) for bit in bits)


def _compare(*outputs: Tuple[str, int]) -> tuple:
    """Биты COMnA1:0, COMnB1:0, COMnC1:0 регистра TCCRnA и управляемые ими выводы."""
    return tuple((7 - 2 * channel - half, port, bit)
                 for channel, (port, bit) in enumerate(outputs) for half in (0, 1))


M328 = Peripherals(
    pwm={0x44: _compare(("D", 6), ("D", 5)), 0x80: _compare(("B", 1), ("B", 2)),
         0xB0: _compare(("B", 3), ("D", 3))},
    uarts=((0xC1, ("D", 0), ("D", 1)),),
    spi=(("B", 2), ("B", 3), ("B", 4), ("B", 5)),
    i2c=(("C", 4), ("C", 5)),
    extint=(("D", 2), ("D", 3)),
    pcint={0x6B: (0, _port("B")), 0x6C: (1, _port("C")), 0x6D: (2, _port("D"))},
    adc=_port("C", range(6)) + (("ADC", 6), ("ADC", 7)),
)
MEGA = Peripherals(
    pwm={0x44: _compare(("B", 7), ("G", 5)), 0x80: _compare(("B", 5), ("B", 6), ("B", 7)),
         0xB0: _compare(("B", 4), ("H", 6)), 0x90: _compare(("E", 3), ("E", 4), ("E", 5)),
         0xA0: _compare(("H", 3), ("H", 4), ("H", 5)), 0x120: _compare(("L", 3), ("L", 4), ("L", 5))},
    uarts=((0xC1, ("E", 0), ("E", 1)), (0xC9, ("D", 2), ("D", 3)),
           (0xD1, ("H", 0), ("H", 1)), (0x131, ("J", 0), ("J", 1))),
    spi=(("B", 0), ("B", 2), ("B", 3), ("B", 1)),
    i2c=(("D", 1), ("D", 0)),
    extint=_port("D", range(4)) + _port("E", range(4, 8)),
    pcint={0x6B: (0, _port("B")), 0x6C: (1, (("E", 0),) + _port("J", range(7))), 0x6D: (2, _port("K"))},
    adc=_port("F") + _port("K"),
)

# В точке слияния регистр или ячейка, принявшие больше значений, становятся
# неизвестными (счётчики задержек); реже меняющиеся (номер пина) сохраняются.
_VALUES_PER_LOCATION = 32
_STARTUP_VALUES = 4096    # startup копирует .data и чистит .bss циклом
_STATES_PER_POINT = 512   # дальше состояния объединяются
_GROUPS = 48              # столько разных наборов регистров r2..r17, Y не смешиваются
_KEY_VALUES = 8           # регистры с большим числом значений группы не различают
_MAX_STEPS = 1_500_000
# Функция, не давшая за столько инструкций ничего нового о пинах (malloc, печать),
# при следующих вызовах не разбирается.
_FUNCTION_BUDGET = 20_000
_MAX_DEPTH = 24
_ISR_STACK = 0xFF00      # стек обработчика: вне SRAM, чтобы не пересекаться с данными
_CALL_CLOBBERED = (0, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 30, 31)
_POINTERS = {"X": 26, "Y": 28, "Z": 30}
_BIT_OPS = frozenset({"and", "andi", "or", "ori", "eor", "com", "sbr", "cbr"})

C, Z, N, V, S, H, T = range(7)
_BRANCHES = {
    "breq": (Z, 1), "brne": (Z, 0), "brcs": (C, 1), "brlo": (C, 1), "brcc": (C, 0), "brsh": (C, 0),
    "brmi": (N, 1), "brpl": (N, 0), "brvs": (V, 1), "brvc": (V, 0), "brlt": (S, 1), "brge": (S, 0),
    "brhs": (H, 1), "brhc": (H, 0), "brts": (T, 1), "brtc": (T, 0),
}
_FLAG_OPS = {
    "sec": (C, 1), "clc": (C, 0), "sez": (Z, 1), "clz": (Z, 0), "sen": (N, 1), "cln": (N, 0),
    "sev": (V, 1), "clv": (V, 0), "ses": (S, 1), "cls": (S, 0), "seh": (H, 1), "clh": (H, 0),
    "set": (T, 1), "clt": (T, 0),
}


# --- значения: число 0..255 или частично известный байт ----------------------

class Sym(NamedTuple):
    zeros: int = 0                # биты, заведомо равные 0
    ones: int = 0                 # биты, заведомо равные 1
    same: int = 0                 # биты, равные битам регистра origin
    inv: int = 0                  # инвертированные биты регистра origin
    origin: Optional[int] = None  # адрес регистра ввода-вывода
    flash: bool = False           # получено из таблицы во flash
    source: Optional[int] = None  # из какой ячейки SRAM прочитано


Value = Union[int, Sym]
UNKNOWN = Sym()


def _parts(v: Value) -> tuple:
    if type(v) is int:
        return (~v & 0xFF, v, 0, 0, None, False)
    return v[:6]


def _make(zeros: int, ones: int, same: int = 0, inv: int = 0,
          origin: Optional[int] = None, flash: bool = False) -> Value:
    zeros &= 0xFF
    ones &= 0xFF
    if zeros | ones == 0xFF:
        return ones
    free = ~(zeros | ones) & 0xFF
    same &= free
    inv &= free
    return Sym(zeros, ones, same, inv, origin if same | inv else None, flash)


def _flash(v: Value) -> bool:
    return type(v) is not int and v.flash


def _unknown(*values: Value) -> Sym:
    return Sym(flash=True) if any(_flash(v) for v in values) else UNKNOWN


def _logic(op: str, a: Value, b: Value) -> Value:
    if type(a) is int and type(b) is int:
        return a & b if op == "and" else a | b if op == "or" else a ^ b
    za, oa, sa, ia, ga, fa = _parts(a)
    zb, ob, sb, ib, gb, fb = _parts(b)
    if ga is not None and gb is not None and ga != gb:
        sa = ia = sb = ib = 0
    origin = ga if ga is not None else gb
    if op == "and":
        zeros = za | zb | (sa & ib) | (ia & sb)
        ones = oa & ob
        same = (sa & ob) | (sb & oa) | (sa & sb)
        inv = (ia & ob) | (ib & oa) | (ia & ib)
    elif op == "or":
        zeros = za & zb
        ones = oa | ob | (sa & ib) | (ia & sb)
        same = (sa & zb) | (sb & za) | (sa & sb)
        inv = (ia & zb) | (ib & za) | (ia & ib)
    else:  # xor
        known = (za | oa) & (zb | ob)
        zeros = (known & ~(oa ^ ob)) | (sa & sb) | (ia & ib)
        ones = (known & (oa ^ ob)) | (sa & ib) | (ia & sb)
        same = (sa & zb) | (sb & za) | (ia & ob) | (ib & oa)
        inv = (sa & ob) | (sb & oa) | (ia & zb) | (ib & za)
    return _make(zeros, ones, same, inv, origin, fa or fb)


def _join(a: Value, b: Value) -> Value:
    if a == b:
        return a
    za, oa, sa, ia, ga, fa = _parts(a)
    zb, ob, sb, ib, gb, fb = _parts(b)
    same = sa & sb if ga == gb else 0
    inv = ia & ib if ga == gb else 0
    result = _make(za & zb, oa & ob, same, inv, ga, fa or fb)
    source_a = getattr(a, "source", None)
    if type(result) is not int and source_a is not None and source_a == getattr(b, "source", None):
        result = result._replace(source=source_a)
    return result


def _covers(general: Value, value: Value) -> bool:
    if general == value:
        return True
    if type(general) is int:
        return False
    zg, og, sg, ig, gg, fg = _parts(general)
    zv, ov, sv, iv, gv, fv = _parts(value)
    if (zg & ~zv) or (og & ~ov) or (sg & ~sv) or (ig & ~iv) or (fv and not fg):
        return False
    if (sg | ig) and gg != gv:
        return False
    return general.source is None or general.source == getattr(value, "source", None)


def _flag_z(v: Value) -> Optional[int]:
    if type(v) is int:
        return int(v == 0)
    return 0 if v.ones else None


def _bit(v: Value, bit: int) -> Optional[int]:
    zeros, ones = _parts(v)[:2]
    mask = 1 << bit
    return 1 if ones & mask else 0 if zeros & mask else None


# --- состояние исполнения ----------------------------------------------------

class _Frame(NamedTuple):
    call: int     # адрес инструкции вызова
    target: int   # вызванная функция
    ret: int
    saved: tuple  # регистры, которые по ABI не меняются при вызове
    sp: Optional[int]


_CALL_SAVED = tuple(range(2, 18)) + (28, 29)


class _State:
    __slots__ = ("regs", "flags", "sp", "low", "base", "delta", "clobbered", "mux", "adcsrb", "rampz", "stack",
                 "root", "main", "no_pin")

    def __init__(self, root: int, base: dict, sp: int, main: bool = False):
        self.regs: list = [UNKNOWN] * 32
        self.flags: list = [None] * 7
        self.sp: Optional[int] = sp
        self.low = sp  # самое низкое значение SP: ниже него в delta только данные
        self.base = base
        self.delta: dict = {}
        self.clobbered = False  # была запись по неизвестному адресу
        self.mux: Value = 0     # ADMUX после сброса
        self.adcsrb: Value = 0  # ADCSRB: бит MUX5 выбирает каналы 8..15
        self.rampz: Value = 0
        self.stack: Tuple[_Frame, ...] = ()
        self.root = root
        self.main = main        # выполнение уже внутри main()
        self.no_pin = False     # ветка, где «переменная с номером пина» равна 255 (пин не назначен)

    def copy(self) -> "_State":
        other = _State.__new__(_State)
        other.regs, other.flags, other.delta = list(self.regs), list(self.flags), dict(self.delta)
        for name in ("sp", "low", "base", "clobbered", "mux", "adcsrb", "rampz", "stack", "root", "main", "no_pin"):
            setattr(other, name, getattr(self, name))
        return other

    def snapshot(self) -> tuple:
        return (tuple(self.regs), tuple(self.flags), self.sp, self.clobbered, self.mux, self.adcsrb, self.rampz,
                frozenset(self.delta.items()), self.no_pin)


def _widen(value: Value) -> Value:
    if type(value) is int:
        return UNKNOWN
    if value.origin is not None:  # копия порта: бит ещё может быть проверен
        return value
    return _unknown(value)


# Инструкции без обращений к памяти и портам (арифметика libgcc и libm).
_PURE = frozenset("""add adc adiw sub subi sbc sbci sbiw and andi or ori eor com neg inc dec tst clr ser
cp cpc cpi cpse mov movw ldi lsl lsr rol ror asr swap bst bld mul muls mulsu fmul fmuls fmulsu rjmp jmp
ret nop set clt sec clc push pop sbrc sbrs lpm elpm""".split())


class _Point:
    """Что уже встречалось в точке слияния."""

    __slots__ = ("states", "merged", "values", "key_regs")

    def __init__(self):
        self.states: set = set()
        self.merged: Dict[Optional[tuple], _State] = {}
        self.values: Dict[int, Optional[set]] = {}
        self.key_regs: Tuple[int, ...] = ()

    def few(self, register: int) -> bool:
        """Регистр принимал здесь мало значений: это не счётчик вроде миллисекунд."""
        seen = self.values.get(register, ())
        return seen is not None and len(seen) <= _KEY_VALUES

    def key_of(self, regs) -> tuple:
        return tuple(regs[i] for i in self.key_regs)

    def nearest(self, key: tuple) -> tuple:
        """Группа, отличающаяся в основном регистрами-счётчиками."""
        weights = [0.0001 if self.values.get(i, ()) is None else 1 / max(1, len(self.values.get(i, ()))) ** 2
                   for i in self.key_regs]
        return min(self.merged, key=lambda other: sum(
            weight for weight, group, value in zip(weights, other, key) if not _covers(group, value)))

    def too_many(self, location: int, value: Value, limit: int) -> bool:
        seen = self.values.get(location, False)
        if seen is False:
            self.values[location] = {value}
            return False
        if seen is None:
            return True
        seen.add(value)
        if len(seen) > limit:
            self.values[location] = None
            return True
        return False


class Explorer:
    def __init__(self, insns: Dict[int, Instruction], flash: Dict[int, int], hw, isr_roots: List[int],
                 should_stop: Optional[Callable[[], bool]] = None, chip: Peripherals = M328,
                 return_size: int = 2):
        self.should_stop = should_stop
        self.chip = chip
        self.pcint, self.pwm = chip.pcint, chip.pwm
        # регистры, установленные биты которых включают аппаратный блок
        self.enable_registers = frozenset((SPCR, TWCR, EIMSK, PCICR, *(ucsrb for ucsrb, _, _ in chip.uarts)))
        # MUX5 в ADCSRB остаётся 0, если программа этот регистр не пишет (только командой sts)
        self.writes_adcsrb = any(insn.mnemonic == "sts" and parse_imm(insn.operands[0]) == _ADCSRB
                                 for insn in insns.values())
        self.return_size = return_size  # байт адреса возврата в стеке: 3 при flash больше 128 КБ
        self.extended_jumps = True      # EIND не меняется: eijmp/eicall идут по адресу Z
        self.insns = insns
        self.flash = flash
        self.sram_start = hw.sram_start
        self.ram_end = hw.sram_end - 1
        self.isr_roots = isr_roots
        self.ports: Dict[int, Tuple[str, str]] = {}
        for table, offset in ((hw.io_regs, hw.io_mem_offset), (hw.mem_regs, 0)):
            for address, info in table.items():
                if info.port_letter:
                    self.ports[address + offset] = (info.port_letter, info.port_kind)
        self.joins = self._join_points()
        self.pure_functions: Dict[int, Tuple[int, ...]] = {}
        self.pure_entries: Dict[int, bool] = {}
        self.cost: Dict[int, int] = {}                # инструкций функции без новых находок
        self.cells_written: Dict[int, Set[int]] = {}  # ячейки SRAM, которые писала функция
        self.pruned: Set[int] = set()
        self.touching: Set[int] = set()  # функции, при разборе которых находились пины
        self.may_touch: Dict[int, bool] = {}
        # Накапливаются между проходами: что меняется после старта и что пишут прерывания.
        self.runtime_written: Set[int] = set()
        self.isr_written: Set[int] = set()
        self.direct_cells: Set[int] = set()  # переменные, записанные командой sts
        self.may_values: Dict[int, Set[int]] = {}
        self.unknown_cells: Set[int] = set()
        self.pairs: Dict[int, Set[int]] = {}  # 16-битные значения, записанные двумя байтами подряд
        self.last_store: tuple = (-1, UNKNOWN, -1, ())  # адрес, значение, место и стек записи
        self.consulted: Set[int] = set()  # ячейки, чьи значения влияли на разбор
        self.image: Dict[int, Value] = {}
        self.data_bytes: Set[int] = set()
        self.events: Dict[tuple, dict] = {}
        self.incomplete = False
        self.steps = 0

    def _join_points(self) -> Set[int]:
        points: Set[int] = set()
        for address, insn in self.insns.items():
            if insn.target is not None:
                points.add(insn.target)
                points.add(address + insn.size)
            elif insn.mnemonic in ("cpse", "sbrc", "sbrs", "sbic", "sbis", "icall", "eicall"):
                points.update((address + 2, address + 4, address + 6))
        return points

    def _knowledge(self) -> Set[tuple]:
        """То, что проход сообщает следующему."""
        # изменение ячейки основным кодом влияет только на защиту констант (_protected)
        known = {("main", a) for a in self.runtime_written
                 if a in self.data_bytes or self.image.get(a, 0) != 0}
        known.update(("isr", a) for a in self.isr_written)
        for a in self.consulted:
            # ноль не даёт ни адреса, ни маски
            known.update(("value", a, v) for v in self.may_values.get(a, ()) if v)
            known.update(("pair", a, v) for v in self.pairs.get(a, ()) if v)
            if a in self.unknown_cells:
                known.add(("unknown", a))
        return known

    def run(self) -> None:
        for _ in range(4):
            before = self._knowledge()
            self.events, self.cost, self.pruned = {}, {}, set()
            self.steps = 0
            self.incomplete = False
            written_by_isr: Set[int] = set()
            start = _State(0, {}, self.ram_end)
            self._explore(0, start, written_by_isr)
            for root in self.isr_roots:
                volatile = self.runtime_written | self.isr_written
                base = {a: v for a, v in self.image.items() if a not in volatile}
                state = _State(root, base, _ISR_STACK, main=True)
                state.mux = state.rampz = UNKNOWN
                if self.writes_adcsrb:
                    state.adcsrb = UNKNOWN
                state.clobbered = ("unknown_store",) in self.events
                self._explore(root, state, written_by_isr)
            self.isr_written = written_by_isr
            if self._knowledge() <= before or self.incomplete:  # проход не узнал ничего нового
                break

    def _explore(self, root: int, state: _State, isr_writes: Set[int]) -> None:
        self._isr_writes = isr_writes
        self._in_isr = state.root in self.isr_roots
        visited: Dict[tuple, _Point] = {}
        work: List[Tuple[int, _State]] = [(root, state)]
        while work:
            pc, st = work.pop()
            while pc is not None:
                if self.steps >= _MAX_STEPS or (
                        self.should_stop and not self.steps & 0x3FF and self.should_stop()):
                    self.incomplete = True
                    return
                if pc in self.joins:
                    st = self._visit(pc, st, visited)
                    if st is None:
                        break
                insn = self.insns.get(pc)
                if insn is None:
                    self._event(("missing", pc), pc, st)
                    break
                self.steps += 1
                if st.stack:
                    function = st.stack[-1].target
                    spent = self.cost[function] = self.cost.get(function, 0) + 1
                    if spent > _FUNCTION_BUDGET and function not in self.touching \
                            and not self._may_touch_pins(function):
                        pc = self._abandon(st)
                        continue
                pc = self._execute(insn, pc, st, work)

    def _visit(self, pc: int, st: _State, visited: Dict[tuple, "_Point"]) -> Optional[_State]:
        if st.sp is not None and st.low < st.sp:  # снятое со стека не различает состояния
            for address in [a for a in st.delta if st.low < a <= st.sp]:
                del st.delta[address]
            st.low = st.sp
        key = (pc, tuple(frame.ret for frame in st.stack), st.main)
        point = visited.get(key)
        if point is None:
            point = visited[key] = _Point()
        limit = _STARTUP_VALUES if not st.stack and not self._in_isr else _VALUES_PER_LOCATION
        seen_values = point.values.get
        for index, value in enumerate(st.regs):
            seen = seen_values(index)
            if (seen is None or value not in seen) and value is not UNKNOWN and point.too_many(index, value, limit):
                st.regs[index] = _widen(value)
        redundant = []  # «неизвестно» там, где и без записи неизвестно
        for address, value in st.delta.items():
            seen = seen_values(address + 0x10000)
            if (seen is None or value not in seen) and value is not UNKNOWN \
                    and point.too_many(address + 0x10000, value, limit):
                value = st.delta[address] = _widen(value)
            if value is UNKNOWN and (address not in st.base or st.clobbered and not self._protected(address)):
                redundant.append(address)
        for address in redundant:
            del st.delta[address]
        snapshot = st.snapshot()
        if not point.merged:
            if snapshot in point.states:
                return None
            if len(point.states) < max(limit, _STATES_PER_POINT):
                point.states.add(snapshot)
                return st
            point.key_regs = tuple(i for i in _CALL_SAVED if point.few(i))
            for other in point.states:
                self._absorb(point, st, other)
        key = point.key_of(st.regs)
        if any(all(map(_covers, other, key)) and self._state_covers(group, st)
               for other, group in point.merged.items()):
            return None
        result = self._absorb(point, st, snapshot).copy()
        result.stack, result.root, result.base = st.stack, st.root, st.base
        return result

    def _absorb(self, point: "_Point", template: _State, snapshot: tuple) -> _State:
        """Объединяет состояние с группой. Разные сохраняемые по ABI регистры (там
        номера пинов и счётчики коротких циклов) по возможности не смешиваются."""
        key = point.key_of(snapshot[0])
        if key not in point.merged and len(point.merged) >= _GROUPS:
            key = point.nearest(key)
        state = point.merged.pop(key, None)
        if state is None:
            state = template.copy()
            regs, flags, state.sp, state.clobbered, state.mux, state.adcsrb, state.rampz, delta, state.no_pin = \
                snapshot
            state.regs, state.flags, state.delta = list(regs), list(flags), dict(delta)
        else:
            state = state.copy()
            self._merge_into(state, snapshot)
        key = point.key_of(state.regs)
        while key in point.merged:
            self._merge_into(state, point.merged.pop(key).snapshot())
            key = point.key_of(state.regs)
        point.merged[key] = state
        return state

    def _lookup(self, st: _State, address: int) -> Value:
        value = st.delta.get(address)
        if value is not None:
            return value
        if st.clobbered and not self._protected(address):
            return UNKNOWN
        return st.base.get(address, UNKNOWN)

    def _protected(self, address: int) -> bool:
        """Константа после старта: запись по неизвестному адресу её не меняет (буферы — не она)."""
        if address in self.runtime_written:
            return False
        value = self.image.get(address)
        return address in self.data_bytes or (value is not None and value != 0)

    def _state_covers(self, general: _State, st: _State) -> bool:
        if (general.sp != st.sp and general.sp is not None) or (st.clobbered and not general.clobbered) \
                or (general.no_pin and not st.no_pin):
            return False
        if not all(map(_covers, general.regs, st.regs)):
            return False
        if any(g is not None and g != s for g, s in zip(general.flags, st.flags)):
            return False
        if not _covers(general.mux, st.mux) or not _covers(general.adcsrb, st.adcsrb) \
                or not _covers(general.rampz, st.rampz):
            return False
        return all(_covers(self._lookup(general, a), self._lookup(st, a))
                   for a in set(general.delta) | set(st.delta))

    def _merge_into(self, merged: _State, snapshot: tuple) -> None:
        regs, flags, sp, clobbered, mux, adcsrb, rampz, delta, no_pin = snapshot
        merged.no_pin = merged.no_pin and no_pin
        merged.regs = list(map(_join, merged.regs, regs))
        merged.flags = [a if a == b else None for a, b in zip(merged.flags, flags)]
        merged.sp = merged.sp if merged.sp == sp else None
        other = merged.copy()
        other.clobbered, other.delta = clobbered, dict(delta)
        keys = set(merged.delta) | set(other.delta)
        joined = {a: _join(self._lookup(merged, a), self._lookup(other, a)) for a in keys}
        merged.clobbered = merged.clobbered or clobbered
        merged.delta = joined
        merged.mux, merged.adcsrb = _join(merged.mux, mux), _join(merged.adcsrb, adcsrb)
        merged.rampz = _join(merged.rampz, rampz)

    # --- события -------------------------------------------------------------

    def _event(self, key: tuple, pc: int, st: _State) -> None:
        if st.no_pin and key[0] == "unknown_pin":
            return
        bucket = self.events.get(key)
        if key[0] not in ("indirect", "missing", "unsupported", "unknown_store", "recursion"):
            self.touching.update(frame.target for frame in st.stack)
        if bucket is None:
            bucket = self.events[key] = {}
            for frame in st.stack:  # функция даёт новое — бюджет начинается заново
                self.cost[frame.target] = 0
        if len(bucket) < 64:
            bucket[(pc, st.root, st.stack)] = None

    def _consume(self, value: Value, pc: int, st: _State, mask: int = 0xFF) -> None:
        """Значение из PINx использовано: эти биты действительно читаются."""
        if type(value) is int or value.origin is None:
            return
        letter, kind = self.ports.get(value.origin, ("", ""))
        if kind != "PIN":
            return
        bits = (value.same | value.inv) & mask
        for bit in range(8):
            if bits >> bit & 1:
                self._event(("read", letter, bit), pc, st)

    # --- память ----------------------------------------------------------------

    def _read(self, address: int, pc: int, st: _State) -> Value:
        if address < 0x20:
            return st.regs[address]
        if address in (_SPL, _SPH):
            if st.sp is None:
                return UNKNOWN
            return (st.sp >> 8 if address == _SPH else st.sp) & 0xFF
        if address == _SREG:
            zeros = ones = 0
            for index, flag in enumerate((C, Z, N, V, S, H, T)):
                if st.flags[flag] == 0:
                    zeros |= 1 << index
                elif st.flags[flag] == 1:
                    ones |= 1 << index
            return _make(zeros, ones)
        if address in self.ports or address in self.pcint:
            return Sym(same=0xFF, origin=address)
        if address == _ADMUX:
            return st.mux
        if address < self.sram_start:
            return UNKNOWN
        if not self._in_isr and address in self.isr_written:
            return Sym(source=address)
        value = self._lookup(st, address)
        return value._replace(source=address) if type(value) is not int else value

    def _write(self, address: int, value: Value, pc: int, st: _State) -> None:
        if address < 0x20:
            st.regs[address] = value
            return
        if address in (_SPL, _SPH):
            if type(value) is not int or st.sp is None:
                st.sp = None
            elif address == _SPH:
                st.sp = (st.sp & 0x00FF) | (value << 8)
                st.low = min(st.low, st.sp)
            else:
                st.sp = (st.sp & 0xFF00) | value
                st.low = min(st.low, st.sp)
            return
        self._consume(value, pc, st)
        if address == _SREG:
            for index, flag in enumerate((C, Z, N, V, S, H, T)):
                st.flags[flag] = _bit(value, index)
            return
        if address in self.ports:
            self._port_write(address, value, pc, st)
            return
        ones = _parts(value)[1]
        if address == _ADMUX:
            st.mux = value
            self._event(("admux", self._channel(st)), pc, st)
        elif address == _ADCSRA and ones & 0x60:  # ADSC или автозапуск
            if ones & 0x20:  # ADATE: дальше канал меняют без нового запуска
                self._event(("adc_auto",), pc, st)
            self._event(("adc", self._channel(st)), pc, st)
        elif address == _ADCSRB:
            st.adcsrb = value
        elif address == _RAMPZ:
            st.rampz = value
        elif address == _EIND:
            if value != 0:
                self.extended_jumps = False
        elif address in self.enable_registers:
            for bit in range(8):
                if ones >> bit & 1:
                    self._event(("reg", address, bit), pc, st)
        elif address in self.pcint:
            group = self.pcint[address][0]
            zeros, ones, same = _parts(value)[:3]
            for bit in range(8):
                if ones >> bit & 1:
                    self._event(("pcint", group, bit), pc, st)
                elif not (zeros | same) >> bit & 1:
                    self._event(("pcint_runtime", group), pc, st)
        elif address in self.pwm:
            for bit, letter, pin in self.pwm[address]:
                if ones >> bit & 1:
                    self._event(("pwm", letter, pin), pc, st)
        if address >= self.sram_start:
            st.delta[address] = value
            for frame in st.stack:
                self.cells_written.setdefault(frame.target, set()).add(address)
            if self._in_isr:
                self._isr_writes.add(address)
            if st.main:
                self.runtime_written.add(address)
            if type(value) is int:
                values = self.may_values.setdefault(address, set())
                if len(values) < 8:
                    values.add(value)
            else:
                self.unknown_cells.add(address)
            other_address, other, other_pc, other_stack = self.last_store
            startup = not st.stack and not st.main and not self._in_isr  # копия .data и обнуление .bss
            # 16-битное значение пишется соседними командами одной функции
            if abs(other_address - address) == 1 and type(value) is int and type(other) is int \
                    and 0 < pc - other_pc <= 16 and other_stack == st.stack and not startup:
                low, high = (value, other) if address < other_address else (other, value)
                self.pairs.setdefault(min(address, other_address), set()).add(high << 8 | low)
            self.last_store = (address, value, pc, st.stack)

    def _stored(self, cell: Optional[int]) -> Set[int]:
        """Все константы, которые программа кладёт в ячейку SRAM; пусто, если бывает и другое."""
        if cell is None:
            return set()
        self.consulted.add(cell)
        if cell in self.unknown_cells:
            return set()
        values = set(self.may_values.get(cell, ()))
        initial = self.image.get(cell)
        if type(initial) is int:
            values.add(initial)
        return values

    def _resolve_pointer(self, low: Value, high: Value) -> Tuple[Value, Value]:
        """Неизвестный в прерывании указатель: если кроме 0 в нём бывает один адрес — берём его."""
        if type(low) is int and type(high) is int:
            return low, high
        lows = {low} if type(low) is int else self._stored(low.source)
        highs = {high} if type(high) is int else self._stored(high.source)
        if not lows or not highs:
            return low, high
        cell = getattr(low, "source", None)
        if cell is not None and getattr(high, "source", None) == cell + 1 and cell in self.pairs:
            found = set(self.pairs[cell])
            initial = self.image.get(cell), self.image.get(cell + 1)
            if type(initial[0]) is int and type(initial[1]) is int:
                found.add(initial[1] << 8 | initial[0])
        else:
            found = {h << 8 | l for l in lows for h in highs}
        found.discard(0)
        if len(found) != 1:
            return low, high
        address = found.pop()
        return address & 0xFF, address >> 8

    def _resolve_mask(self, value: Value, other: Value) -> Value:
        """Маска бита, сохранённая в переменной, когда вторая сторона операции — регистр порта."""
        if type(value) is int or type(other) is int or (
                other.origin not in self.ports and other.origin not in self.pcint):
            return value
        found = self._stored(value.source) - {0}
        return found.pop() if len(found) == 1 else value

    def _channel(self, st: _State) -> Optional[int]:
        """Выбранный вход АЦП; None, если он неизвестен или это не одиночный вход."""
        zeros, ones = _parts(st.mux)[:2]
        if len(self.chip.adc) <= 8:
            return ones & 0x0F if (zeros | ones) & 0x0F == 0x0F else None
        high_zeros, high_ones = _parts(st.adcsrb)[:2]
        if (zeros | ones) & 0x1F != 0x1F or ones & 0x18 or not (high_zeros | high_ones) & 0x08:
            return None
        return ones & 0x07 | high_ones & 0x08

    def _port_write(self, address: int, value: Value, pc: int, st: _State) -> None:
        letter, kind = self.ports[address]
        zeros, ones, same, inv, origin, _ = _parts(value)
        if origin != address:
            same = inv = 0
        rmw = bool(same | inv)  # изменение отдельных битов, а не запись всего порта
        for bit in range(8):
            mask = 1 << bit
            if ones & mask:
                state = "set"
            elif zeros & mask:
                state = "clear"
            elif same & mask:
                continue
            elif inv & mask:
                state = "toggle"
            else:
                state = "runtime"
            self._event(("port", letter, kind, bit, state, rmw), pc, st)

    def _access(self, pointer: Value, high: Value, pc: int, st: _State, value: Optional[Value]) -> Value:
        """Чтение (value is None) или запись по указателю."""
        if type(pointer) is int and type(high) is int:
            address = pointer | (high << 8)
            if st.no_pin and address in self.ports:
                # digitalWrite/Read(255) читает за концом таблиц пинов: адрес порта случайный
                return UNKNOWN if value is None else value
            if value is None:
                return self._read(address, pc, st)
            self._write(address, value, pc, st)
            return value
        if _flash(pointer) or _flash(high):
            # Адрес порта взят из таблицы пинов Arduino, а номер пина неизвестен.
            self._event(("unknown_pin", "read" if value is None else "write"), pc, st)
        if value is None:
            return UNKNOWN
        self._consume(value, pc, st)
        if not (_flash(pointer) or _flash(high)):
            st.clobbered = True
            st.delta = {a: v for a, v in st.delta.items()
                        if self._protected(a) or (st.sp is not None and a > st.sp)}
            self._event(("unknown_store",), pc, st)
            if self._looks_like_port_write(pc, st):
                self._event(("unknown_port",), pc, st)
        return value

    def _looks_like_port_write(self, pc: int, st: _State) -> bool:
        """``*p |= mask`` по указателю, прочитанному из переменной, а не вычисленному:
        так меняют порт, выбранный во время работы (массивы элементов это не делают)."""
        insn = self.insns[pc]
        pointer = insn.operands[0].strip().upper() if insn.mnemonic == "st" else ""
        if pointer not in _POINTERS:
            return False
        source, changed, address = parse_reg(insn.operands[1]), False, pc
        for _ in range(4):
            address = previous_address(self.insns, address)
            if address is None:
                return False
            m, ops = self.insns[address].mnemonic, self.insns[address].operands
            if not ops or parse_reg(ops[0]) != source:
                continue
            if m in _BIT_OPS:
                changed = True
            elif m == "ld" and ops[1].strip().upper() == pointer:
                return changed and self._loaded_from_memory(_POINTERS[pointer], address, st.stack)
        return False

    def _loaded_from_memory(self, pair: int, pc: int, stack: tuple) -> bool:
        """Пара регистров перед pc получена чтением памяти (возможно, в вызывающей функции)."""
        tracked, frames, address = {pair, pair + 1}, list(stack), pc
        for _ in range(24):
            if frames and address == frames[-1].target:
                address = frames.pop().call
            address = previous_address(self.insns, address)
            if address is None:
                return False
            m, ops = self.insns[address].mnemonic, self.insns[address].operands
            if m in ("call", "rcall", "ret"):
                return False
            if not ops or m in ("st", "std", "sts", "out", "push", "cp", "cpc", "cpi", "cpse", "tst"):
                continue
            d = parse_reg(ops[0])
            if d is None:
                continue
            written = {d, d + 1} if m in ("movw", "adiw", "sbiw") else {d}
            if not written & tracked:
                continue
            if m in ("ld", "ldd", "lds"):
                return True
            if m not in ("mov", "movw"):
                return False
            s = parse_reg(ops[1])
            tracked = (tracked - written) | ({s, s + 1} if m == "movw" else {s})
        return False

    # --- инструкции -------------------------------------------------------------

    def _loop_exit(self, st: _State, pc: int) -> None:
        """Выход из счётного цикла (Z = 1 после dec/subi/sbiw): счётчик равен нулю."""
        previous = self.insns.get(pc - 2)
        if previous is None or st.flags[Z] != 1 or previous.mnemonic not in ("dec", "subi", "sbiw"):
            return
        d = parse_reg(previous.operands[0])
        st.regs[d] = 0
        if previous.mnemonic == "sbiw":
            st.regs[d + 1] = 0

    def _fork(self, st: _State, target: int, work: list) -> None:
        work.append((target, st.copy()))

    def _call(self, target: int, pc: int, ret: int, st: _State) -> Optional[int]:
        if target == 0:
            return None  # перезапуск
        if len(st.stack) >= _MAX_DEPTH or any(frame.target == target for frame in st.stack):
            self._event(("recursion",), pc, st)  # повторный вход не разбирается
            self._clobber_call(st)
            return ret
        if any(type(st.regs[i]) is not int for i in self._pure_inputs(target)):
            self._clobber_call(st)  # арифметика над неизвестными числами: считать нечего
            return ret
        if self.cost.get(target, 0) > _FUNCTION_BUDGET:
            self._skip_function(target, st)
            return ret
        if not st.stack and not self._in_isr:
            st.base = {**st.base, **st.delta}
            st.delta = {}
            following = self.insns.get(ret)
            if following is not None and following.mnemonic in ("jmp", "rjmp"):
                st.main = True  # call main; jmp _exit
            self.image = dict(st.base)  # последним вызовом из reset будет main
        frame = _Frame(pc, target, ret, tuple(st.regs[i] for i in _CALL_SAVED), st.sp)
        if st.sp is not None:
            st.sp -= self.return_size
            st.low = min(st.low, st.sp)
        st.stack = st.stack + (frame,)
        return target

    def _pure_inputs(self, entry: int) -> Tuple[int, ...]:
        """Аргументы вычислительной функции (без памяти и портов) с ветвлениями.

        Это деление, умножение и float из libgcc/libm: с неизвестными аргументами
        их разбор только размножает состояния. () — функция не такая.
        """
        cached = self.pure_functions.get(entry)
        if cached is not None:
            return cached
        self.pure_functions[entry] = ()  # на случай рекурсии
        body: Set[int] = set()
        work, branches, callees = [entry], False, set()
        while work:
            address = work.pop()
            if address in body:
                continue
            insn = self.insns.get(address)
            if insn is None:
                return ()
            m = insn.mnemonic
            if m in ("call", "rcall"):
                if insn.target is None or insn.target != address + insn.size and not self._is_pure(insn.target):
                    return ()
                if insn.target != address + insn.size:
                    callees.add(insn.target)
            elif m not in _PURE and not m.startswith("br"):
                return ()
            body.add(address)
            if m.startswith("br") or m in ("cpse", "sbrc", "sbrs"):
                branches = True
                if m in ("cpse", "sbrc", "sbrs"):
                    work.extend((address + 4, address + 6))
            if insn.target is not None and m not in ("call", "rcall"):
                work.append(insn.target)
            if m not in ("ret", "rjmp", "jmp"):
                work.append(address + insn.size)
        inputs: Set[int] = set()
        written: Set[int] = set()
        for address in sorted(body):
            m, ops = self.insns[address].mnemonic, self.insns[address].operands
            registers = [parse_reg(op) for op in ops]
            d = registers[0] if registers else None
            same = len(registers) == 2 and d == registers[1]
            if not (m in ("ldi", "ser", "clr", "pop") or same and m in ("eor", "sub")):
                reads = registers[1:] if m in ("mov", "movw") else registers
                if m in ("movw", "adiw", "sbiw"):
                    reads = [r for x in reads if x is not None for r in (x, x + 1)]
                inputs.update(r for r in reads if r is not None and r not in written)
            if d is not None and m not in ("cp", "cpc", "cpi", "push", "tst", "sbrc", "sbrs", "bst"):
                written.update((d, d + 1) if m in ("movw", "adiw", "sbiw") else (d,))
        for callee in callees:
            inputs.update(set(self._pure_inputs(callee)) - written)
        result = tuple(sorted(inputs - {0, 1})) if branches else ()
        self.pure_functions[entry] = result
        return result

    def _is_pure(self, entry: int) -> bool:
        cached = self.pure_entries.get(entry)
        if cached is None:
            self.pure_entries[entry] = False
            seen: Set[int] = set()
            work = [entry]
            cached = True
            while work and cached:
                address = work.pop()
                if address in seen:
                    continue
                seen.add(address)
                insn = self.insns.get(address)
                if insn is None:
                    cached = False
                    break
                m = insn.mnemonic
                if m in ("call", "rcall"):
                    cached = insn.target is not None and (
                        insn.target == address + insn.size or self._is_pure(insn.target))
                elif m not in _PURE and not m.startswith("br"):
                    cached = False
                if m in ("cpse", "sbrc", "sbrs"):
                    work.extend((address + 4, address + 6))
                if insn.target is not None and m not in ("call", "rcall"):
                    work.append(insn.target)
                if m not in ("ret", "rjmp", "jmp"):
                    work.append(address + insn.size)
            self.pure_entries[entry] = cached
        return cached

    def _skip_function(self, target: int, st: _State) -> None:
        self.pruned.add(target)
        self._clobber_call(st)
        for cell in self.cells_written.get(target, ()):
            st.delta[cell] = UNKNOWN

    def _abandon(self, st: _State) -> int:
        """Выйти из функции без пинов, разбор которой не заканчивается (malloc)."""
        frame = st.stack[-1]
        st.stack = st.stack[:-1]
        for index, value in zip(_CALL_SAVED, frame.saved):
            st.regs[index] = value
        st.sp = frame.sp
        self._skip_function(frame.target, st)
        return frame.ret

    def _may_touch_pins(self, entry: int) -> bool:
        """Может ли функция (с вызываемыми) обращаться к пинам — по коду, без исполнения."""
        cached = self.may_touch.get(entry)
        if cached is None:
            self.may_touch[entry] = True  # на случай рекурсии
            seen: Set[int] = set()
            work = [entry]
            cached = table = pointer = False
            while work and not cached:
                address = work.pop()
                insn = self.insns.get(address)
                if address in seen or insn is None:
                    continue
                seen.add(address)
                m, ops = insn.mnemonic, insn.operands
                if m in ("jmp", "rjmp") and self._is_prologue_save(insn.target):
                    work.append(address + insn.size)  # пролог вернётся сюда через ijmp
                    continue
                if m in ("sbi", "cbi", "sbic", "sbis", "icall", "ijmp", "eicall", "eijmp"):
                    cached = True
                elif m in ("in", "out"):
                    cached = (parse_imm(ops[m == "in"]) or 0) + 0x20 in self.ports
                elif m in ("lds", "sts"):
                    cached = parse_imm(ops[m == "lds"]) in self.ports
                elif m in ("lpm", "elpm"):
                    table = True
                elif m in ("ld", "ldd", "st", "std"):
                    pointer = True
                elif m in ("call", "rcall") and insn.target not in (None, address + insn.size, 0):
                    cached = self._may_touch_pins(insn.target)
                if m in ("cpse", "sbrc", "sbrs"):
                    work.extend((address + 4, address + 6))
                if insn.target is not None and m not in ("call", "rcall"):
                    work.append(insn.target)
                if m not in ("ret", "reti", "rjmp", "jmp", "ijmp", "eijmp"):
                    work.append(address + insn.size)
            cached = cached or table and pointer  # таблица пинов Arduino и запись по указателю
            self.may_touch[entry] = cached
        return cached

    def _is_prologue_save(self, address: Optional[int]) -> bool:
        """__prologue_saves__ из libgcc: push ..., выделение кадра и ijmp (eijmp) обратно."""
        while address in self.insns and self.insns[address].mnemonic in ("push", "in", "sub", "sbc", "cli", "out"):
            address += 2
        insn = self.insns.get(address)
        return insn is not None and insn.mnemonic in ("ijmp", "eijmp") and \
            getattr(self.insns.get(address - 2), "mnemonic", "") == "out"

    def _clobber_call(self, st: _State) -> None:
        for index in _CALL_CLOBBERED:
            st.regs[index] = UNKNOWN
        st.flags = [None] * 7
        st.regs[1] = 0

    def _split(self, d: int, nxt: int, st: _State, work: list) -> None:
        """В прерывании переменная из SRAM неизвестна; если в ней бывает всего два-три
        значения (tone_pins: номер пина или 255), разбирается каждое по отдельности.

        Только отдельные переменные, записываемые командой sts: не байты указателя."""
        cell = getattr(st.regs[d], "source", None)
        if cell not in self.direct_cells or cell in self.pairs or cell - 1 in self.pairs:
            return
        values = sorted(self._stored(cell))
        if not 0 < len(values) <= 3:
            return
        sentinel = self.image.get(cell) == 0xFF and len(values) > 1
        for value in values[1:]:
            other = st.copy()
            other.regs[d] = value
            other.no_pin = other.no_pin or (sentinel and value == 0xFF)
            work.append((nxt, other))
        st.regs[d] = values[0]
        st.no_pin = st.no_pin or (sentinel and values[0] == 0xFF)

    def _indirect(self, st: _State) -> List[int]:
        """Цели icall/ijmp: точный Z или функции, чьи адреса программа кладёт в SRAM.

        Для eicall/eijmp адрес тот же, пока в EIND остаётся 0 (так делает avr-gcc:
        функции дальше 128 КБ вызываются через трамплины в начале flash)."""
        low, high = st.regs[30], st.regs[31]
        if type(low) is int and type(high) is int:
            return [(low | (high << 8)) * 2]
        sources = (getattr(low, "source", None), getattr(high, "source", None))
        if None in sources:
            return []
        self.consulted.update(sources)
        lows = self.may_values.get(sources[0], set()) | {self.image.get(sources[0])}
        highs = self.may_values.get(sources[1], set()) | {self.image.get(sources[1])}
        words = {h << 8 | l for l in lows if type(l) is int for h in highs if type(h) is int}
        if sources[1] == sources[0] + 1 and sources[0] in self.pairs:
            # указатель пишется целиком: байты разных записей не смешиваются
            initial = self.image.get(sources[0]), self.image.get(sources[1])
            words = set(self.pairs[sources[0]])
            if type(initial[0]) is int and type(initial[1]) is int:
                words.add(initial[1] << 8 | initial[0])
        return sorted(
            address for address in {word * 2 for word in words}
            if address and address in self.insns and self._is_function_start(address)
        )

    def _enter_cases(self, targets: List[int], st: _State, work: list) -> int:
        st.regs[0] = st.regs[30] = st.regs[31] = UNKNOWN
        if self.return_size == 3:
            st.regs[24] = UNKNOWN
        for target in targets[1:]:
            work.append((target, st.copy()))
        return targets[0]

    def _is_function_start(self, address: int) -> bool:
        previous = self.insns.get(address - 2) or self.insns.get(address - 4)
        return previous is None or previous.mnemonic in ("ret", "reti", "jmp", "rjmp", "ijmp", "eijmp")

    def _skip(self, pc: int, st: _State, condition: Optional[bool], work: list) -> int:
        following = self.insns.get(pc + 2)
        target = pc + 2 + (following.size if following else 2)
        if condition is None:
            self._fork(st, target, work)
            return pc + 2
        return target if condition else pc + 2

    def _execute(self, insn: Instruction, pc: int, st: _State, work: list) -> Optional[int]:
        m, ops = insn.mnemonic, insn.operands
        nxt = pc + insn.size
        r, f = st.regs, st.flags
        d = parse_reg(ops[0]) if ops else None

        if m in ("ldi", "ser"):
            value = 0xFF if m == "ser" else parse_imm(ops[1])
            r[d] = UNKNOWN if value is None else value & 0xFF
        elif m == "mov":
            r[d] = r[parse_reg(ops[1])]
        elif m == "movw":
            s = parse_reg(ops[1])
            r[d], r[d + 1] = r[s], r[s + 1]
        elif m in ("add", "adc", "sub", "sbc", "cp", "cpc", "subi", "sbci", "cpi", "lsl", "rol"):
            self._arithmetic(m, ops, d, pc, st)
        elif m in ("and", "andi", "or", "ori", "eor", "sbr", "cbr", "tst", "clr", "com"):
            self._bitwise(m, ops, d, pc, st)
        elif m in ("lsr", "asr", "ror", "swap"):
            a = r[d]
            self._consume(a, pc, st)
            zeros, ones = _parts(a)[:2]
            if m == "swap":
                r[d] = _make((zeros << 4 | zeros >> 4), (ones << 4 | ones >> 4), flash=_flash(a))
            else:
                top = (zeros & 0x80, ones & 0x80) if m == "asr" else (
                    (0x80 if f[C] == 0 else 0, 0x80 if f[C] == 1 else 0) if m == "ror" else (0x80, 0))
                carry = _bit(a, 0)
                r[d] = _make(zeros >> 1 | top[0], ones >> 1 | top[1], flash=_flash(a))
                negative = _bit(r[d], 7)
                f[C], f[Z], f[N] = carry, _flag_z(r[d]), negative
                f[V] = None if carry is None or negative is None else negative ^ carry
                f[S] = None if f[V] is None else negative ^ f[V]
        elif m in ("inc", "dec", "neg"):
            a = r[d]
            self._consume(a, pc, st)
            if type(a) is int:
                if m == "neg":
                    result = -a & 0xFF
                    r[d] = result
                    f[C], f[Z], f[N] = int(result != 0), int(result == 0), result >> 7
                    f[V] = int(result == 0x80)
                    f[S] = f[N] ^ f[V]
                else:
                    res = execute_alu(m, a)
                    r[d] = res.value
                    f[Z], f[N], f[V], f[S] = (res.flags[k] for k in "ZNVS")
            else:
                r[d] = _unknown(a)
                f[Z] = f[N] = f[V] = f[S] = None
                if m == "neg":
                    f[C] = f[H] = None
        elif m in ("adiw", "sbiw"):
            k = parse_imm(ops[1])
            low, high = r[d], r[d + 1]
            if k == 0 and not (type(low) is int and type(high) is int):
                f[C] = f[V] = 0  # проверка указателя на ноль: значение не меняется
                f[Z] = f[N] = f[S] = None
            elif type(low) is int and type(high) is int and k is not None:
                res = execute_alu(m, low | high << 8, k, width=16)
                r[d], r[d + 1] = res.value & 0xFF, res.value >> 8
                for flag, name in ((Z, "Z"), (C, "C"), (N, "N"), (V, "V"), (S, "S")):
                    f[flag] = res.flags[name]
            else:
                r[d] = r[d + 1] = _unknown(low, high)
                f[C] = f[Z] = f[N] = f[V] = f[S] = None
        elif m in ("mul", "muls", "mulsu", "fmul", "fmuls", "fmulsu"):
            a, b = r[d], r[parse_reg(ops[1])]
            self._consume(a, pc, st)
            self._consume(b, pc, st)
            if type(a) is int and type(b) is int:
                signed_a = m in ("muls", "mulsu", "fmuls", "fmulsu") and a >= 128
                signed_b = m in ("muls", "fmuls") and b >= 128
                product = (a - 256 * signed_a) * (b - 256 * signed_b)
                if m.startswith("fmul"):
                    product <<= 1
                product &= 0xFFFF
                r[0], r[1] = product & 0xFF, product >> 8
                f[C], f[Z] = product >> 15, int(product == 0)
            else:
                r[0] = r[1] = _unknown(a, b)
                f[C] = f[Z] = None
        elif m in _FLAG_OPS:
            flag, value = _FLAG_OPS[m]
            f[flag] = value
        elif m in ("bset", "bclr"):
            index = parse_imm(ops[0])
            if index is not None and index < 7:
                f[(C, Z, N, V, S, H, T)[index]] = int(m == "bset")
        elif m == "bst":
            bit = parse_imm(ops[1])
            self._consume(r[d], pc, st, 1 << bit)
            f[T] = _bit(r[d], bit)
        elif m == "bld":
            bit = 1 << parse_imm(ops[1])
            zeros, ones, same, inv, origin, flash = _parts(r[d])
            zeros = (zeros & ~bit) | (bit if f[T] == 0 else 0)
            ones = (ones & ~bit) | (bit if f[T] == 1 else 0)
            r[d] = _make(zeros, ones, same & ~bit, inv & ~bit, origin, flash)
        elif m in ("ld", "ldd", "lds"):
            if m == "lds":
                address = parse_imm(ops[1])
                r[d] = UNKNOWN if address is None else self._read(address, pc, st)
            else:
                value = self._indexed(ops[1], None, pc, st)
                r[d] = value
            if self._in_isr:
                self._split(d, nxt, st, work)
        elif m in ("st", "std"):
            self._indexed(ops[0], r[parse_reg(ops[1])], pc, st,
                          data_copy=not st.stack and not self._in_isr and ops[1] == "r0")
        elif m == "sts":
            address = parse_imm(ops[0])
            if address is not None:
                self.direct_cells.add(address)
                self._write(address, r[parse_reg(ops[1])], pc, st)
        elif m == "in":
            io = parse_imm(ops[1])
            r[d] = UNKNOWN if io is None else self._read(io + 0x20, pc, st)
        elif m == "out":
            io = parse_imm(ops[0])
            if io is not None:
                self._write(io + 0x20, r[parse_reg(ops[1])], pc, st)
        elif m in ("sbi", "cbi"):
            address, bit = parse_imm(ops[0]) + 0x20, parse_imm(ops[1])
            if address in self.ports:
                letter, kind = self.ports[address]
                self._event(("port", letter, kind, bit, "set" if m == "sbi" else "clear", True), pc, st)
            elif address == EIMSK and m == "sbi":
                self._event(("reg", address, bit), pc, st)
        elif m in ("lpm", "elpm"):
            z_low, z_high = r[30], r[31]
            value: Value = Sym(flash=True)
            if type(z_low) is int and type(z_high) is int:
                address = z_low | z_high << 8
                if m == "elpm":
                    address = address | st.rampz << 16 if type(st.rampz) is int else -1
                value = self.flash.get(address, value)
                if ops and ops[-1] == "Z+":
                    step = (z_low | z_high << 8) + 1
                    r[30], r[31] = step & 0xFF, step >> 8 & 0xFF
                    if m == "elpm" and step > 0xFFFF and type(st.rampz) is int:
                        st.rampz = (st.rampz + 1) & 0xFF
            elif ops and ops[-1] == "Z+":
                r[30] = r[31] = _unknown(z_low, z_high)
                if m == "elpm":
                    st.rampz = UNKNOWN
            r[d if d is not None else 0] = value
        elif m == "push":
            if st.sp is not None:
                st.delta[st.sp] = r[d]
                st.sp -= 1
                st.low = min(st.low, st.sp)
        elif m == "pop":
            if st.sp is None:
                r[d] = UNKNOWN
            else:
                st.sp += 1
                r[d] = self._lookup(st, st.sp)
        elif m in _BRANCHES or m in ("brbs", "brbc", "brie", "brid"):
            if m in _BRANCHES:
                flag, expected = _BRANCHES[m]
                known = f[flag]
            elif m in ("brbs", "brbc"):
                index = parse_imm(ops[0])
                known = f[(C, Z, N, V, S, H, T)[index]] if index is not None and index < 7 else None
                expected = int(m == "brbs")
            else:
                known, expected = None, 1
            if insn.target is None:
                return nxt
            if known is None:
                if m in _BRANCHES:
                    taken = st.copy()
                    taken.flags[flag] = expected
                    st.flags[flag] = 1 - expected
                    self._loop_exit(taken if expected else st, pc)
                    work.append((insn.target, taken))
                else:
                    self._fork(st, insn.target, work)
                return nxt
            return insn.target if known == expected else nxt
        elif m == "cpse":
            a, b = r[d], r[parse_reg(ops[1])]
            self._consume(a, pc, st)
            self._consume(b, pc, st)
            condition = None
            if type(a) is int and type(b) is int:
                condition = a == b
            elif (_parts(a)[1] & _parts(b)[0]) | (_parts(a)[0] & _parts(b)[1]):
                condition = False
            return self._skip(pc, st, condition, work)
        elif m in ("sbrc", "sbrs"):
            bit = parse_imm(ops[1])
            self._consume(r[d], pc, st, 1 << bit)
            known = _bit(r[d], bit)
            return self._skip(pc, st, None if known is None else known == int(m == "sbrs"), work)
        elif m in ("sbic", "sbis"):
            address, bit = parse_imm(ops[0]) + 0x20, parse_imm(ops[1])
            letter, kind = self.ports.get(address, ("", ""))
            if kind == "PIN":
                self._event(("read", letter, bit), pc, st)
            return self._skip(pc, st, None, work)
        elif m in ("rjmp", "jmp"):
            if insn.target in (None, 0):
                return None
            if (type(r[30]) is not int or type(r[31]) is not int) and table_jump(self.insns, insn.target) is not None:
                targets = switch_targets(self.insns, self.flash, pc)
                if targets:
                    return self._enter_cases(targets, st, work)
            return insn.target
        elif m in ("call", "rcall"):
            if insn.target is None:
                self._clobber_call(st)
                return nxt
            if insn.target == nxt:  # rcall .+0: место в стеке
                if st.sp is not None:
                    st.sp -= self.return_size
                    st.low = min(st.low, st.sp)
                return nxt
            return self._call(insn.target, pc, nxt, st)
        elif m in ("icall", "ijmp", "eicall", "eijmp"):
            call = m.endswith("call")
            usable = m[0] != "e" or self.extended_jumps
            targets = self._indirect(st) if usable else []
            if not targets and not call and usable:
                start = table_jump_before(self.insns, pc)  # таблица, развёрнутая прямо в функции
                cases = [] if start is None else switch_targets(self.insns, self.flash, start)
                if cases:
                    return self._enter_cases(cases, st, work)
            if not targets:
                self._event(("indirect", m), pc, st)
                if not call:
                    return None
                self._clobber_call(st)
                return nxt
            if not call and st.stack and is_trampoline(self.insns, st.stack[-1].target, pc):
                # __tablejump2__: дальше выполняется уже вызванная функция, а не трамплин
                st.stack = st.stack[:-1] + (st.stack[-1]._replace(target=targets[0]),)
            for target in targets[1:]:
                other = st.copy()
                entry = self._call(target, pc, nxt, other) if call else target
                if entry is not None:
                    work.append((entry, other))
            return self._call(targets[0], pc, nxt, st) if call else targets[0]
        elif m in ("ret", "reti"):
            if not st.stack:
                return None
            frame = st.stack[-1]
            st.stack = st.stack[:-1]
            if st.sp is not None:
                st.sp += self.return_size
            st.regs[1] = 0  # ABI: после возврата нулевой регистр снова 0
            return frame.ret
        elif m not in ("nop", "sleep", "wdr", "break", "spm", "sei", "cli"):
            self._event(("unsupported", m), pc, st)
        return nxt

    def _indexed(self, operand: str, value: Optional[Value], pc: int, st: _State,
                 data_copy: bool = False) -> Value:
        """ld/st по X, Y, Z с пост-инкрементом, пре-декрементом или смещением."""
        r = st.regs
        displaced = parse_disp_operand(operand)
        if displaced:
            low, offset = displaced
            mode = ""
        else:
            parsed = parse_ptr_operand(operand)
            if not parsed:
                return UNKNOWN
            low, mode = parsed
            offset = 0
        lo, hi = self._resolve_pointer(r[low], r[low + 1])
        step = 0
        if type(lo) is int and type(hi) is int:
            address = lo | hi << 8
            if mode == "-":
                address = (address - 1) & 0xFFFF
                step = -1
            elif mode == "+":
                step = 1
            effective = (address + offset) & 0xFFFF
            moved = (lo | hi << 8) + step
            if data_copy:
                self.data_bytes.add(effective)
            result = self._access(effective & 0xFF, effective >> 8, pc, st, value)
            if step:
                r[low], r[low + 1] = moved & 0xFF, moved >> 8 & 0xFF
            return result
        result = self._access(lo, hi, pc, st, value)
        if mode:
            r[low] = r[low + 1] = _unknown(lo, hi)
        return result

    def _arithmetic(self, m: str, ops: tuple, d: int, pc: int, st: _State) -> None:
        r, f = st.regs, st.flags
        rr = None
        if m in ("lsl", "rol"):
            rr, b = d, r[d]
            m = "add" if m == "lsl" else "adc"
        elif m in ("subi", "sbci", "cpi"):
            value = parse_imm(ops[1])
            b = UNKNOWN if value is None else value & 0xFF
        else:
            rr = parse_reg(ops[1])
            b = r[rr]
        a = r[d]
        self._consume(a, pc, st)
        self._consume(b, pc, st)
        chained = m in ("adc", "sbc", "cpc", "sbci")
        carry = f[C] if chained else 0
        writes = m not in ("cp", "cpc", "cpi")
        if rr == d and m in ("add", "adc"):  # сдвиг влево
            zeros, ones = _parts(a)[:2]
            result = _make(zeros << 1 | (1 if carry == 0 else 0), ones << 1 | (1 if carry == 1 else 0),
                           flash=_flash(a))
            r[d] = result
            negative, out = _bit(result, 7), _bit(a, 7)
            f[C], f[Z], f[N], f[H] = out, _flag_z(result), negative, _bit(a, 3)
            f[V] = None if out is None or negative is None else negative ^ out
            f[S] = None if f[V] is None else negative ^ f[V]
            return
        if rr == d and m in ("sub", "cp"):
            if writes:
                r[d] = 0
            f[C], f[Z], f[N], f[V], f[S], f[H] = 0, 1, 0, 0, 0, 0
            return
        if rr == d and m in ("sbc", "cpc") and carry is not None:
            if writes:
                r[d] = -carry & 0xFF
            f[C], f[N], f[S], f[H], f[V] = carry, carry, carry, carry, 0
            f[Z] = 0 if carry else f[Z]
            return
        if type(a) is int and type(b) is int and carry is not None:
            old_z = f[Z]
            res = execute_alu(m, a, b, carry_in=carry, old_z=1 if old_z is None else old_z)
            if writes:
                r[d] = res.value
            f[C], f[Z], f[N], f[V], f[S], f[H] = (res.flags[k] for k in "CZNVSH")
            if m in ("sbc", "cpc", "sbci") and old_z is None and res.value == 0:
                f[Z] = None
            return
        if b == 0 and m in ("add", "sub", "subi"):
            f[C], f[Z], f[N], f[V], f[S], f[H] = 0, _flag_z(a), _bit(a, 7), 0, _bit(a, 7), 0
            return
        f[C] = f[Z] = f[N] = f[V] = f[S] = f[H] = None
        if m in ("cp", "cpi") and ((_parts(a)[1] & _parts(b)[0]) | (_parts(a)[0] & _parts(b)[1])):
            f[Z] = 0
        if writes:
            r[d] = _unknown(a, b)

    def _bitwise(self, m: str, ops: tuple, d: int, pc: int, st: _State) -> None:
        r, f = st.regs, st.flags
        a = r[d]
        if m == "com":
            self._consume(a, pc, st)
            result = _logic("xor", a, 0xFF)
            f[C] = 1
        elif m == "clr" or (m == "eor" and parse_reg(ops[1]) == d):
            result = 0
        elif m == "tst" or (m in ("and", "or") and parse_reg(ops[1]) == d):
            self._consume(a, pc, st)
            result = a
        else:
            if m in ("andi", "ori", "sbr", "cbr"):
                value = parse_imm(ops[1])
                b: Value = UNKNOWN if value is None else value & 0xFF
                if m == "cbr" and type(b) is int:
                    b = ~b & 0xFF
            else:
                b = r[parse_reg(ops[1])]
            a, b = self._resolve_mask(a, b), self._resolve_mask(b, a)
            operation = "and" if m in ("and", "andi", "cbr") else "or" if m in ("or", "ori", "sbr") else "xor"
            if operation == "and":  # маска показывает, какие биты PINx нужны
                self._consume(a, pc, st, b if type(b) is int else 0xFF)
                self._consume(b, pc, st, a if type(a) is int else 0xFF)
            else:
                self._consume(a, pc, st)
                self._consume(b, pc, st)
            result = _logic(operation, a, b)
        if m != "tst":
            r[d] = result
        negative = _bit(result, 7)
        f[Z], f[N], f[V], f[S] = _flag_z(result), negative, 0, negative
