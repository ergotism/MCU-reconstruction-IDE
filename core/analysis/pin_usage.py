"""Какими пинами прошивка AVR управляет и какие читает (статический анализ, без AI).

Обращения к пинам находит ``pin_explorer``; здесь они превращаются в список
пинов с местами в коде и в комментарий для начала C++. Пин, номер которого
известен только во время работы, попадает в «не определено».
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple

from core.analysis.avr_hardware_defs import get_hardware_defs
from core.analysis.avr_jump_tables import parse_instructions
from core.analysis.ir_program import IRProgram, build_ir_program
from core.analysis.pin_explorer import (
    EIMSK, M328, MEGA, PCICR, SPCR, TWCR, Explorer,
)
from core.mcu_profiles import get_mcu_profile

PIN_BLOCK_BEGIN = "// ==== Пины прошивки: статический анализ машинного кода, без AI ===="
PIN_BLOCK_END = "// ==== конец списка пинов ===="

# Классические AVR с регистрами PINx/DDRx/PORTx.
_SUPPORTED = {
    "atmega328p", "atmega328pb", "atmega168p", "atmega2560", "atmega1280",
    "atmega32u4", "atmega8", "attiny85",
}
# Аппаратные функции (АЦП, ШИМ, UART, SPI, I2C, прерывания) разбираются только здесь.
_CHIPS = {"atmega328p": M328, "atmega328pb": M328, "atmega168p": M328,
          "atmega2560": MEGA, "atmega1280": MEGA}
_INTERRUPTS = tuple(f"прерывание INT{n}" for n in range(8))


# --- отчёт ---------------------------------------------------------------------

@dataclass(frozen=True)
class PinSite:
    address: int      # место в коде, где выбран пин (вызов или сама инструкция)
    function: str     # функция, содержащая это место
    callee: str = ""  # вызванная функция, если это вызов

    def text(self) -> str:
        arrow = f" → {self.callee}" if self.callee else ""
        return f"0x{self.address:04X} {self.function}{arrow}"


@dataclass
class PinInfo:
    port: str         # буква порта или "ADC" для A6/A7 (только АЦП)
    bit: int
    name: str
    group: str = ""   # "output" | "input" | "both"
    summary: List[str] = field(default_factory=list)
    sites: Dict[str, List[PinSite]] = field(default_factory=dict)

    @property
    def register_name(self) -> str:
        return f"ADC{self.bit}" if self.port == "ADC" else f"P{self.port}{self.bit}"


@dataclass
class PinReport:
    mcu_type: str
    board_id: str
    supported: bool = True
    pins: List[PinInfo] = field(default_factory=list)
    unresolved: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def pin(self, name: str) -> Optional[PinInfo]:
        """Пин по первой части имени: "D13", "A0", "PB6"."""
        for item in self.pins:
            if name in (item.name.split(" / ")[0], item.register_name):
                return item
        return None


class _Report:
    def __init__(self, explorer: Explorer, program: IRProgram, hw, board_id: str):
        self.explorer = explorer
        self.program = program
        self.hw = hw
        self.report = PinReport(program.mcu_type, board_id)
        self.spi_master = True
        self.pins: Dict[Tuple[str, int], PinInfo] = {}
        self.vector_names = {v.handler: f"ISR_{v.name}" for v in program.vectors if v.handler is not None}

    def name_of(self, entry: int, root: int) -> str:
        if entry == 0:
            return "reset_handler"
        function = self.program.functions.get(entry)
        if function is not None:
            return function.name
        return self.vector_names.get(entry, f"sub_{entry:04x}")

    def site(self, raw: tuple) -> PinSite:
        pc, root, stack = raw
        frames = stack[1:] if root == 0 else stack
        outer = stack[0].target if root == 0 and stack else root
        if frames:
            caller = frames[-2].target if len(frames) > 1 else outer
            return PinSite(frames[-1].call, self.name_of(caller, root), self.name_of(frames[-1].target, root))
        return PinSite(pc, self.name_of(stack[-1].target if stack else root, root))

    def pin(self, port: str, bit: int) -> PinInfo:
        item = self.pins.get((port, bit))
        if item is None:
            if port == "ADC":
                name = f"A{bit}"
            else:
                name = self.hw.pin_label(port, bit) or f"P{port}{bit}"
            item = self.pins[(port, bit)] = PinInfo(port, bit, name)
        return item

    def add(self, port: str, bit: int, action: str, events: dict) -> None:
        item = self.pin(port, bit)
        bucket = item.sites.setdefault(action, [])
        for raw in events:
            site = self.site(raw)
            if site not in bucket:
                bucket.append(site)

    def build(self) -> PinReport:
        events = self.explorer.events
        self._gpio(events)
        chip = _CHIPS.get(self.program.mcu_type)
        if chip:
            self._peripherals(events, chip)
        else:
            self.report.notes.append(
                f"Для {self.program.mcu_type} разбираются только регистры портов: АЦП, ШИМ, UART, "
                "SPI, I2C и прерывания по пинам не учтены.")
        self._classify()
        self._unresolved(events)
        return self.report

    def _gpio(self, events: dict) -> None:
        outputs = {(k[1], k[3]) for k in events if k[0] == "port" and k[2] == "DDR" and k[4] == "set"}
        for key, sites in events.items():
            if key[0] == "read":
                self.add(key[1], key[2], "read", sites)
            if key[0] != "port":
                continue
            _, letter, kind, bit, state, rmw = key
            if kind == "DDR":
                if state == "set":
                    self.add(letter, bit, "OUTPUT", sites)
                elif state == "clear" and rmw:
                    self.add(letter, bit, "INPUT", sites)
                elif state == "runtime":
                    self.add(letter, bit, "DDR?", sites)
            elif kind == "PIN" and state in ("set", "toggle"):
                self.add(letter, bit, "toggle", sites)
            elif kind == "PIN" and state == "runtime":
                self.add(letter, bit, "value", sites)
            elif kind == "PORT":
                if state == "set":
                    self.add(letter, bit, "HIGH", sites)
                elif state == "clear" and (rmw or (letter, bit) in outputs):
                    self.add(letter, bit, "LOW", sites)
                elif state == "toggle":
                    self.add(letter, bit, "toggle", sites)
                elif state == "runtime" and (rmw or (letter, bit) in outputs):
                    self.add(letter, bit, "value", sites)

    def _peripherals(self, events: dict, chip) -> None:
        def reg(address: int, bit: int) -> Optional[dict]:
            return events.get(("reg", address, bit))

        for key, sites in events.items():
            if key[0] == "pwm":
                self.add(key[1], key[2], "PWM", sites)
        starts = [k[1] for k in events if k[0] == "adc"]
        if starts:
            channels = {c for c in starts if c is not None}
            # С MUX5 канал окончателен только при запуске: ADMUX могли записать раньше ADCSRB.
            if len(chip.adc) <= 8 or None in starts or ("adc_auto",) in events:
                channels |= {k[1] for k in events if k[0] == "admux" and k[1] is not None}
            for channel in sorted(c for c in channels if c < len(chip.adc)):
                sites = {**events.get(("adc", channel), {}), **events.get(("admux", channel), {})}
                self.add(*chip.adc[channel], "analogRead", sites)
            if ("admux", None) in events or (None in starts and not channels):
                self.report.unresolved.append("номер аналогового входа (analogRead) вычисляется во время работы")
        for ucsrb, rx, tx in chip.uarts:
            for bit, pin, action in ((4, rx, "UART RX"), (3, tx, "UART TX")):
                if reg(ucsrb, bit):
                    self.add(*pin, action, reg(ucsrb, bit))
        if reg(SPCR, 6):
            master = reg(SPCR, 4)
            for action, pin in zip(("SPI SS", "SPI MOSI", "SPI MISO", "SPI SCK"), chip.spi):
                self.add(*pin, action + ("" if master else " (ведомый)"), reg(SPCR, 6))
            self.spi_master = bool(master)
        if reg(TWCR, 2):
            for action, pin in zip(("I2C SDA", "I2C SCL"), chip.i2c):
                self.add(*pin, action, reg(TWCR, 2))
        for bit, pin in enumerate(chip.extint):
            if reg(EIMSK, bit):
                self.add(*pin, _INTERRUPTS[bit], reg(EIMSK, bit))
        for group, pins in chip.pcint.values():
            if not reg(PCICR, group):
                continue
            for bit, pin in enumerate(pins):
                if ("pcint", group, bit) in events:
                    self.add(*pin, "прерывание PCINT", events[("pcint", group, bit)])
            found = any(("pcint", group, bit) in events for bit in range(8))
            if ("pcint_runtime", group) in events and not found:
                ports = "/".join(sorted({f"P{port}" for port, _ in pins}))
                self.report.unresolved.append(
                    f"маска прерываний по изменению пинов порта {ports} задаётся во время работы")

    def _classify(self) -> None:
        master = self.spi_master
        drives = {"OUTPUT", "PWM", "UART TX"} | (
            {"SPI MOSI", "SPI SCK", "SPI SS"} if master else {"SPI MISO (ведомый)"})
        for item in self.pins.values():
            actions = set(item.sites)
            is_output = bool(actions & drives)
            is_input = bool(actions & {"INPUT", "read", "analogRead", "UART RX", "SPI MISO", "прерывание PCINT",
                                       "SPI SS (ведомый)", "SPI MOSI (ведомый)", "SPI SCK (ведомый)",
                                       *_INTERRUPTS})
            configured_input = "INPUT" in actions
            if actions & {"I2C SDA", "I2C SCL"} or (is_output and (configured_input or "analogRead" in actions)):
                item.group = "both"
            elif is_output or (not is_input and actions & {"HIGH", "LOW", "toggle", "value", "DDR?"}):
                item.group = "output"
            else:
                item.group = "input"
            summary = []
            if "OUTPUT" in actions:
                summary.append("OUTPUT")
            if configured_input:
                summary.append("INPUT_PULLUP" if "HIGH" in actions else "INPUT")
            elif item.group == "input" and "HIGH" in actions:
                summary.append("подтяжка включена (INPUT_PULLUP)")
            if "DDR?" in actions:
                summary.append("направление задаётся во время работы")
            writes = [a for a in ("HIGH", "LOW") if a in actions]
            if actions & {"I2C SDA", "I2C SCL"}:
                if "HIGH" in actions:
                    summary.append("включается внутренняя подтяжка")
            elif item.group != "input" and not (writes == ["HIGH"] and configured_input):
                if writes and "value" not in actions:
                    summary.append("пишется " + " и ".join(writes))
                if "toggle" in actions:
                    summary.append("переключается")
                if "value" in actions:
                    summary.append("пишется значение, вычисляемое в программе")
                if not is_output and writes and "value" not in actions:
                    summary.append("OUTPUT не задан" + (" (HIGH включает подтяжку)" if "HIGH" in writes else ""))
            for action in ("PWM", "analogRead", "UART RX", "UART TX", "SPI SS", "SPI MOSI", "SPI MISO",
                           "SPI SCK", "SPI SS (ведомый)", "SPI MOSI (ведомый)", "SPI MISO (ведомый)",
                           "SPI SCK (ведомый)", "I2C SDA", "I2C SCL", *_INTERRUPTS, "прерывание PCINT"):
                if action in actions:
                    summary.append("ШИМ (выход таймера)" if action == "PWM" else action)
            if "read" in actions:
                summary.append("читается")
            item.summary = summary or ["настраивается"]
        order = {"D": 0, "A": 1}

        def key(item: PinInfo) -> tuple:
            short = item.name.split(" / ")[0]
            if short[:1] in order and short[1:].isdigit():
                return order[short[0]], int(short[1:])
            return 2, item.register_name

        self.report.pins = sorted(self.pins.values(), key=key)

    def _unresolved(self, events: dict) -> None:
        def places(sites: dict) -> str:
            found = sorted({self.site(raw).text() for raw in sites})
            return "; ".join(found[:3]) + (f" и ещё {len(found) - 3}" if len(found) > 3 else "")

        out = self.report.unresolved
        # Без точки входа или обработчика часть кода не проверена (о рекурсии — ниже).
        out += [text for text in self.program.problems if not text.startswith("Рекурсивные")]
        if ("recursion",) in events:
            out.append("рекурсивные вызовы разобраны не полностью (проверен только первый вход): "
                       + places(events[("recursion",)]))
        written = events.get(("unknown_pin", "write"), {})
        read = events.get(("unknown_pin", "read"), {})
        if written or read:
            out.append("номер пина берётся из переменной или вычисляется во время работы: "
                       + places({**written, **read}))
        if ("unknown_port",) in events:
            out.append("биты меняются по адресу из переменной (возможно, это порт, и его пины не учтены): "
                       + places(events[("unknown_port",)]))
        for key, sites in events.items():
            if key[0] == "indirect":
                out.append(f"косвенный переход {key[1]} не разрешён, код за ним не проверен: {places(sites)}")
            elif key[0] == "missing":
                out.append(f"нет кода по адресу 0x{key[1]:04X}: {places(sites)}")
            elif key[0] == "unsupported":
                out.append(f"инструкция {key[1]} не разбирается: {places(sites)}")
        if self.explorer.incomplete:
            out.append("анализ остановлен по лимиту шагов: список может быть неполным")
        if self.explorer.pruned:
            names = sorted(self.name_of(entry, 0) for entry in self.explorer.pruned)
            self.report.notes.append(
                "Часть повторных вызовов не разбиралась (в них долго не находилось ничего о пинах): "
                + ", ".join(names[:6]) + ("…" if len(names) > 6 else ""))


def analyze_pins(program: IRProgram, raw_asm: str, board_id: str = "",
                 should_stop: Optional[Callable[[], bool]] = None) -> PinReport:
    """Находит пины по IR-программе (точки входа) и полному тексту ASM."""
    mcu = (program.mcu_type or "").lower()
    if mcu not in _SUPPORTED:
        report = PinReport(mcu, board_id, supported=False)
        report.notes.append(f"Анализ пинов для {mcu} не поддерживается.")
        return report
    hw = get_hardware_defs(mcu, board_id or None)
    insns = parse_instructions(raw_asm, mcu, program.f_cpu, hw)
    isr_roots = [v.handler for v in program.vectors if v.handler is not None]
    flash_size = int((get_mcu_profile(mcu) or {}).get("flash_size", 0))
    explorer = Explorer(insns, program.flash, hw, isr_roots, should_stop, chip=_CHIPS.get(mcu, M328),
                        return_size=3 if flash_size > 128 * 1024 else 2)
    explorer.run()
    return _Report(explorer, program, hw, board_id).build()


def build_pin_block(raw_asm: str, *, mcu_type: str, f_cpu: int, board_id: str = "",
                    function_names: Optional[Dict[int, str]] = None,
                    should_stop: Optional[Callable[[], bool]] = None) -> Tuple[str, PinReport]:
    """Комментарий со списком пинов прямо из текста ASM; ValueError, если ASM не разобрать."""
    program = build_ir_program(raw_asm, mcu_type=mcu_type, f_cpu=f_cpu, function_names=function_names)
    report = analyze_pins(program, raw_asm, board_id=board_id, should_stop=should_stop)
    return render_pin_block(report), report


_SITE_GROUPS = (
    ("режим", ("OUTPUT", "INPUT", "DDR?")),
    ("запись", ("HIGH", "LOW", "toggle", "value", "PWM")),
    ("чтение", ("read", "analogRead")),
    ("аппаратно", ("UART RX", "UART TX", "I2C SDA", "I2C SCL", *_INTERRUPTS,
                   "прерывание PCINT", "SPI SS", "SPI MOSI", "SPI MISO", "SPI SCK", "SPI SS (ведомый)",
                   "SPI MOSI (ведомый)", "SPI MISO (ведомый)", "SPI SCK (ведомый)")),
)


def render_pin_block(report: PinReport) -> str:
    """Комментарий для начала C++-файла."""
    board = f", плата {report.board_id}" if report.board_id else ""
    lines = [PIN_BLOCK_BEGIN, f"// МК {report.mcu_type}{board}."]
    if not report.supported:
        return _comment(lines + [f"// {note}" for note in report.notes] + [PIN_BLOCK_END])
    lines.append("// Найдено без запуска прошивки: пин может использоваться только при некотором условии.")
    for group, title in (("output", "Выходы (управляются)"), ("input", "Входы (читаются)"),
                         ("both", "Двунаправленные")):
        pins = [p for p in report.pins if p.group == group]
        if not pins and group == "both":
            continue
        lines += ["//", f"// {title}:"]
        if not pins:
            lines.append("//   не найдены")
        for item in pins:
            lines.append(f"//   {item.name} ({item.register_name}): {', '.join(item.summary)}")
            listed: Set[str] = set()
            for label, actions in _SITE_GROUPS:
                sites = sorted({s.text() for a, bucket in item.sites.items() if a in actions for s in bucket})
                if label == "запись":  # включение подтяжки внутри pinMode уже названо в «режим»
                    sites = [site for site in sites if site not in listed]
                    if item.group == "input":
                        label = "подтяжка"
                listed.update(sites)
                if not sites:
                    continue
                more = f" и ещё {len(sites) - 3}" if len(sites) > 3 else ""
                lines.append(f"//       {label}: " + "; ".join(sites[:3]) + more)
    lines.append("//")
    if report.unresolved:
        lines.append("// Не определено статически:")
        lines += [f"//   - {text}" for text in report.unresolved]
    else:
        lines.append("// Не определено статически: ничего.")
    lines += [f"// {note}" for note in report.notes]
    return _comment(lines + [PIN_BLOCK_END])


def _comment(lines: List[str]) -> str:
    # Имена функций задаёт пользователь: перевод строки или «\\» в конце сломали бы комментарий.
    return "".join(" ".join(line.splitlines()).replace("\\", "/") + "\n" for line in lines)


def pin_block_span(code: str) -> Optional[Tuple[int, int]]:
    """Где в C++ стоит список пинов (вместе с пустой строкой после него)."""
    start = code.find(PIN_BLOCK_BEGIN)
    end = code.find(PIN_BLOCK_END, start) if start >= 0 else -1
    if end < 0:
        return None
    end += len(PIN_BLOCK_END)
    for _ in range(2):
        if code.startswith("\n", end):
            end += 1
    return start, end


def insert_pin_block(code: str, block: str) -> str:
    """Ставит список пинов в начало C++ или заменяет уже имеющийся."""
    block = block.rstrip("\n") + "\n\n"
    start, end = pin_block_span(code) or (0, 0)
    return code[:start] + block + code[end:]
