"""
Справочники аппаратных регистров (SFR/MMIO), битов, границ SRAM и распиновки
Arduino для всех 9 AVR-профилей из `core/mcu_profiles.py`.

Поддерживает автоматическое дополнение таблиц парсингом `avr/io*.h` из
установленного `avr-gcc` (при наличии на машине пользователя).
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


@dataclass(frozen=True)
class RegisterInfo:
    name: str
    desc: str = ""
    peripheral: str = ""  # "gpio", "uart0", "timer0", "adc", "spi", "i2c", "eeprom", "wdt", "cpu", ...
    verbose_only: bool = False  # True для рутины (SPL/SPH/SREG в прологах)
    port_letter: str = ""       # "B", "C", ... для PIN/DDR/PORT
    port_kind: str = ""         # "PIN", "DDR", "PORT"


# Границы SRAM (start, size) по даташитам AVR
AVR_SRAM_BOUNDS: Dict[str, Tuple[int, int]] = {
    "atmega328p": (0x0100, 2048),
    "atmega328pb": (0x0100, 2048),
    "atmega168p": (0x0100, 1024),
    "atmega8": (0x0060, 1024),
    "atmega32u4": (0x0100, 2560),
    "atmega2560": (0x0200, 8192),
    "atmega1280": (0x0200, 8192),
    "atmega4809": (0x2800, 6144),
    "attiny85": (0x0060, 512),
}

# Имена заголовков avr-libc для парсинга дополнений
_MCU_IO_HEADER: Dict[str, str] = {
    "atmega328p": "iom328p.h",
    "atmega328pb": "iom328pb.h",
    "atmega168p": "iom168p.h",
    "atmega8": "iom8.h",
    "atmega32u4": "iom32u4.h",
    "atmega2560": "iom2560.h",
    "atmega1280": "iom1280.h",
    "atmega4809": "iom4809.h",
    "attiny85": "iotn85.h",
}


def _port_triplet(io_or_mem: Dict[int, RegisterInfo], base: int, letter: str) -> None:
    io_or_mem[base] = RegisterInfo(f"PIN{letter}", f"входной регистр порта P{letter}", f"gpio_{letter.lower()}", port_letter=letter, port_kind="PIN")
    io_or_mem[base + 1] = RegisterInfo(f"DDR{letter}", f"направление порта P{letter} (1=выход)", f"gpio_{letter.lower()}", port_letter=letter, port_kind="DDR")
    io_or_mem[base + 2] = RegisterInfo(f"PORT{letter}", f"выход/подтяжка порта P{letter}", f"gpio_{letter.lower()}", port_letter=letter, port_kind="PORT")


def _build_m328_io() -> Dict[int, RegisterInfo]:
    r: Dict[int, RegisterInfo] = {}
    _port_triplet(r, 0x03, "B")
    _port_triplet(r, 0x06, "C")
    _port_triplet(r, 0x09, "D")
    r.update({
        0x15: RegisterInfo("TIFR0", "флаги прерываний Timer0", "timer0"),
        0x16: RegisterInfo("TIFR1", "флаги прерываний Timer1", "timer1"),
        0x17: RegisterInfo("TIFR2", "флаги прерываний Timer2", "timer2"),
        0x1B: RegisterInfo("PCIFR", "флаги Pin Change INT", "extint"),
        0x1C: RegisterInfo("EIFR", "флаги внешних прерываний", "extint"),
        0x1D: RegisterInfo("EIMSK", "маска внешних прерываний INT0/INT1", "extint"),
        0x1E: RegisterInfo("GPIOR0", "регистр общего назначения I/O 0", "cpu"),
        0x1F: RegisterInfo("EECR", "управление EEPROM", "eeprom"),
        0x20: RegisterInfo("EEDR", "данные EEPROM", "eeprom"),
        0x21: RegisterInfo("EEARL", "адрес EEPROM (мл.)", "eeprom"),
        0x22: RegisterInfo("EEARH", "адрес EEPROM (ст.)", "eeprom"),
        0x23: RegisterInfo("GTCCR", "общее управление таймерами", "timer0"),
        0x24: RegisterInfo("TCCR0A", "управление Timer0 A", "timer0"),
        0x25: RegisterInfo("TCCR0B", "управление Timer0 B / предделитель", "timer0"),
        0x26: RegisterInfo("TCNT0", "счётчик Timer0", "timer0"),
        0x27: RegisterInfo("OCR0A", "сравнение Timer0 A (ШИМ)", "timer0"),
        0x28: RegisterInfo("OCR0B", "сравнение Timer0 B (ШИМ)", "timer0"),
        0x2A: RegisterInfo("GPIOR1", "регистр общего назначения I/O 1", "cpu"),
        0x2B: RegisterInfo("GPIOR2", "регистр общего назначения I/O 2", "cpu"),
        0x2C: RegisterInfo("SPCR", "управление SPI", "spi"),
        0x2D: RegisterInfo("SPSR", "статус SPI", "spi"),
        0x2E: RegisterInfo("SPDR", "данные SPI", "spi"),
        0x30: RegisterInfo("ACSR", "аналоговый компаратор", "ac"),
        0x33: RegisterInfo("SMCR", "режим сна CPU", "cpu"),
        0x34: RegisterInfo("MCUSR", "причина сброса MCU", "cpu"),
        0x35: RegisterInfo("MCUCR", "управление MCU / подтяжки", "cpu"),
        0x37: RegisterInfo("SPMCSR", "управление записью Flash (SPM)", "flash"),
        0x3D: RegisterInfo("SPL", "указатель стека (мл.)", "cpu", verbose_only=True),
        0x3E: RegisterInfo("SPH", "указатель стека (ст.)", "cpu", verbose_only=True),
        0x3F: RegisterInfo("SREG", "регистр статуса CPU", "cpu", verbose_only=True),
    })
    return r


def _add_usart(mem: Dict[int, RegisterInfo], base: int, idx: int) -> None:
    p = f"uart{idx}"
    mem[base + 0] = RegisterInfo(f"UCSR{idx}A", f"статус UART{idx}", p)
    mem[base + 1] = RegisterInfo(f"UCSR{idx}B", f"управление/прерывания UART{idx}", p)
    mem[base + 2] = RegisterInfo(f"UCSR{idx}C", f"формат кадра UART{idx}", p)
    mem[base + 4] = RegisterInfo(f"UBRR{idx}L", f"делитель скорости UART{idx} (мл.)", p)
    mem[base + 5] = RegisterInfo(f"UBRR{idx}H", f"делитель скорости UART{idx} (ст.)", p)
    mem[base + 6] = RegisterInfo(f"UDR{idx}", f"буфер данных UART{idx}", p)


def _add_timer16(mem: Dict[int, RegisterInfo], base: int, idx: int, *, has_c: bool = False) -> None:
    p = f"timer{idx}"
    mem[base + 0] = RegisterInfo(f"TCCR{idx}A", f"управление Timer{idx} A", p)
    mem[base + 1] = RegisterInfo(f"TCCR{idx}B", f"управление Timer{idx} B / предделитель", p)
    mem[base + 2] = RegisterInfo(f"TCCR{idx}C", f"управление Timer{idx} C", p)
    mem[base + 4] = RegisterInfo(f"TCNT{idx}L", f"счётчик Timer{idx} (мл.)", p)
    mem[base + 5] = RegisterInfo(f"TCNT{idx}H", f"счётчик Timer{idx} (ст.)", p)
    mem[base + 6] = RegisterInfo(f"ICR{idx}L", f"захват Timer{idx} (мл.)", p)
    mem[base + 7] = RegisterInfo(f"ICR{idx}H", f"захват Timer{idx} (ст.)", p)
    mem[base + 8] = RegisterInfo(f"OCR{idx}AL", f"сравнение Timer{idx} A (мл.)", p)
    mem[base + 9] = RegisterInfo(f"OCR{idx}AH", f"сравнение Timer{idx} A (ст.)", p)
    mem[base + 10] = RegisterInfo(f"OCR{idx}BL", f"сравнение Timer{idx} B (мл.)", p)
    mem[base + 11] = RegisterInfo(f"OCR{idx}BH", f"сравнение Timer{idx} B (ст.)", p)
    if has_c:
        mem[base + 12] = RegisterInfo(f"OCR{idx}CL", f"сравнение Timer{idx} C (мл.)", p)
        mem[base + 13] = RegisterInfo(f"OCR{idx}CH", f"сравнение Timer{idx} C (ст.)", p)


def _build_m328_mem() -> Dict[int, RegisterInfo]:
    m: Dict[int, RegisterInfo] = {
        0x60: RegisterInfo("WDTCSR", "сторожевой таймер (WDT)", "wdt"),
        0x61: RegisterInfo("CLKPR", "предделитель тактовой частоты", "cpu"),
        0x64: RegisterInfo("PRR", "снижение энергопотребления периферии", "cpu"),
        0x66: RegisterInfo("OSCCAL", "калибровка внутреннего RC-генератора", "cpu"),
        0x68: RegisterInfo("PCICR", "управление Pin Change INT", "extint"),
        0x69: RegisterInfo("EICRA", "управление фронтами INT0/INT1", "extint"),
        0x6B: RegisterInfo("PCMSK0", "маска PCINT0..7", "extint"),
        0x6C: RegisterInfo("PCMSK1", "маска PCINT8..14", "extint"),
        0x6D: RegisterInfo("PCMSK2", "маска PCINT16..23", "extint"),
        0x6E: RegisterInfo("TIMSK0", "маска прерываний Timer0", "timer0"),
        0x6F: RegisterInfo("TIMSK1", "маска прерываний Timer1", "timer1"),
        0x70: RegisterInfo("TIMSK2", "маска прерываний Timer2", "timer2"),
        0x78: RegisterInfo("ADCL", "результат АЦП (мл.)", "adc"),
        0x79: RegisterInfo("ADCH", "результат АЦП (ст.)", "adc"),
        0x7A: RegisterInfo("ADCSRA", "управление/статус АЦП", "adc"),
        0x7B: RegisterInfo("ADCSRB", "источник запуска АЦП", "adc"),
        0x7C: RegisterInfo("ADMUX", "мультиплексор и Vref АЦП", "adc"),
        0x7E: RegisterInfo("DIDR0", "отключение цифровых входов ADC0..5", "adc"),
        0x7F: RegisterInfo("DIDR1", "отключение цифровых входов AIN0..1", "ac"),
        0xB0: RegisterInfo("TCCR2A", "управление Timer2 A", "timer2"),
        0xB1: RegisterInfo("TCCR2B", "управление Timer2 B / предделитель", "timer2"),
        0xB2: RegisterInfo("TCNT2", "счётчик Timer2", "timer2"),
        0xB3: RegisterInfo("OCR2A", "сравнение Timer2 A (ШИМ)", "timer2"),
        0xB4: RegisterInfo("OCR2B", "сравнение Timer2 B (ШИМ)", "timer2"),
        0xB6: RegisterInfo("ASSR", "асинхронный режим Timer2", "timer2"),
        0xB8: RegisterInfo("TWBR", "делитель скорости I2C (TWI)", "i2c"),
        0xB9: RegisterInfo("TWSR", "статус I2C (TWI)", "i2c"),
        0xBA: RegisterInfo("TWAR", "ведомый адрес I2C", "i2c"),
        0xBB: RegisterInfo("TWDR", "данные I2C (TWI)", "i2c"),
        0xBC: RegisterInfo("TWCR", "управление I2C (TWI)", "i2c"),
        0xBD: RegisterInfo("TWAMR", "маска адреса I2C", "i2c"),
    }
    _add_timer16(m, 0x80, 1)
    _add_usart(m, 0xC0, 0)
    return m


def _build_m2560_maps() -> Tuple[Dict[int, RegisterInfo], Dict[int, RegisterInfo]]:
    io = _build_m328_io()
    _port_triplet(io, 0x00, "A")
    _port_triplet(io, 0x0C, "E")
    _port_triplet(io, 0x0F, "F")
    _port_triplet(io, 0x12, "G")
    io.update({
        0x18: RegisterInfo("TIFR3", "флаги прерываний Timer3", "timer3"),
        0x19: RegisterInfo("TIFR4", "флаги прерываний Timer4", "timer4"),
        0x1A: RegisterInfo("TIFR5", "флаги прерываний Timer5", "timer5"),
        0x3B: RegisterInfo("RAMPZ", "расширенный байт адреса Z (ELPM)", "cpu", verbose_only=True),
        0x3C: RegisterInfo("EIND", "расширенный байт EIJMP/EICALL", "cpu", verbose_only=True),
    })
    mem = _build_m328_mem()
    mem.update({
        0x64: RegisterInfo("PRR0", "энергосбережение периферии 0", "cpu"),
        0x65: RegisterInfo("PRR1", "энергосбережение периферии 1", "cpu"),
        0x6A: RegisterInfo("EICRB", "управление фронтами INT4..7", "extint"),
        0x71: RegisterInfo("TIMSK3", "маска прерываний Timer3", "timer3"),
        0x72: RegisterInfo("TIMSK4", "маска прерываний Timer4", "timer4"),
        0x73: RegisterInfo("TIMSK5", "маска прерываний Timer5", "timer5"),
        0x7D: RegisterInfo("DIDR2", "отключение цифровых входов ADC8..15", "adc"),
    })
    _add_timer16(mem, 0x80, 1, has_c=True)
    _add_timer16(mem, 0x90, 3, has_c=True)
    _add_timer16(mem, 0xA0, 4, has_c=True)
    _add_timer16(mem, 0x120, 5, has_c=True)
    _port_triplet(mem, 0x100, "H")
    _port_triplet(mem, 0x103, "J")
    _port_triplet(mem, 0x106, "K")
    _port_triplet(mem, 0x109, "L")
    _add_usart(mem, 0xC8, 1)
    _add_usart(mem, 0xD0, 2)
    _add_usart(mem, 0x130, 3)
    return io, mem


def _build_m32u4_maps() -> Tuple[Dict[int, RegisterInfo], Dict[int, RegisterInfo]]:
    io = _build_m328_io()
    _port_triplet(io, 0x0C, "E")
    _port_triplet(io, 0x0F, "F")
    io.pop(0x17, None)  # нет Timer2
    io[0x18] = RegisterInfo("TIFR3", "флаги прерываний Timer3", "timer3")
    io[0x19] = RegisterInfo("TIFR4", "флаги прерываний Timer4", "timer4")
    io[0x29] = RegisterInfo("PLLCSR", "управление PLL (USB)", "usb")
    mem = {k: v for k, v in _build_m328_mem().items() if k not in (0x70, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB6, 0xC0, 0xC1, 0xC2, 0xC4, 0xC5, 0xC6)}
    _add_timer16(mem, 0x80, 1, has_c=True)
    _add_timer16(mem, 0x90, 3, has_c=True)
    _add_usart(mem, 0xC8, 1)
    mem.update({
        0x71: RegisterInfo("TIMSK3", "маска прерываний Timer3", "timer3"),
        0x72: RegisterInfo("TIMSK4", "маска прерываний Timer4", "timer4"),
        0xD7: RegisterInfo("UHWCON", "аппаратная конфигурация USB", "usb"),
        0xD8: RegisterInfo("USBCON", "управление USB", "usb"),
        0xE0: RegisterInfo("UDCON", "управление USB-устройством", "usb"),
        0xE1: RegisterInfo("UDINT", "флаги прерываний USB", "usb"),
        0xE9: RegisterInfo("UENUM", "выбор конечной точки USB", "usb"),
        0xF1: RegisterInfo("UEDATX", "FIFO данных USB endpoint", "usb"),
    })
    return io, mem


def _build_m8_maps() -> Tuple[Dict[int, RegisterInfo], Dict[int, RegisterInfo]]:
    io: Dict[int, RegisterInfo] = {
        0x00: RegisterInfo("TWBR", "делитель скорости I2C", "i2c"),
        0x01: RegisterInfo("TWSR", "статус I2C", "i2c"),
        0x02: RegisterInfo("TWAR", "адрес I2C", "i2c"),
        0x03: RegisterInfo("TWDR", "данные I2C", "i2c"),
        0x04: RegisterInfo("ADCL", "результат АЦП (мл.)", "adc"),
        0x05: RegisterInfo("ADCH", "результат АЦП (ст.)", "adc"),
        0x06: RegisterInfo("ADCSRA", "управление/статус АЦП", "adc"),
        0x07: RegisterInfo("ADMUX", "мультиплексор АЦП", "adc"),
        0x09: RegisterInfo("UBRRL", "делитель скорости UART (мл.)", "uart0"),
        0x0A: RegisterInfo("UCSRB", "управление UART", "uart0"),
        0x0B: RegisterInfo("UCSRA", "статус UART", "uart0"),
        0x0C: RegisterInfo("UDR", "данные UART", "uart0"),
        0x0D: RegisterInfo("SPCR", "управление SPI", "spi"),
        0x0E: RegisterInfo("SPSR", "статус SPI", "spi"),
        0x0F: RegisterInfo("SPDR", "данные SPI", "spi"),
        0x1C: RegisterInfo("EECR", "управление EEPROM", "eeprom"),
        0x1D: RegisterInfo("EEDR", "данные EEPROM", "eeprom"),
        0x1E: RegisterInfo("EEARL", "адрес EEPROM (мл.)", "eeprom"),
        0x1F: RegisterInfo("EEARH", "адрес EEPROM (ст.)", "eeprom"),
        0x20: RegisterInfo("UCSRC", "формат кадра UART / UBRRH", "uart0"),
        0x21: RegisterInfo("WDTCR", "сторожевой таймер (WDT)", "wdt"),
        0x32: RegisterInfo("TCNT0", "счётчик Timer0", "timer0"),
        0x33: RegisterInfo("TCCR0", "управление Timer0", "timer0"),
        0x36: RegisterInfo("TWCR", "управление I2C", "i2c"),
        0x38: RegisterInfo("TIFR", "флаги прерываний таймеров", "timer0"),
        0x39: RegisterInfo("TIMSK", "маска прерываний таймеров", "timer0"),
        0x3D: RegisterInfo("SPL", "указатель стека (мл.)", "cpu", verbose_only=True),
        0x3E: RegisterInfo("SPH", "указатель стека (ст.)", "cpu", verbose_only=True),
        0x3F: RegisterInfo("SREG", "регистр статуса CPU", "cpu", verbose_only=True),
    }
    _port_triplet(io, 0x10, "D")
    _port_triplet(io, 0x13, "C")
    _port_triplet(io, 0x16, "B")
    return io, {}


def _build_tn85_maps() -> Tuple[Dict[int, RegisterInfo], Dict[int, RegisterInfo]]:
    io: Dict[int, RegisterInfo] = {
        0x04: RegisterInfo("ADCL", "результат АЦП (мл.)", "adc"),
        0x05: RegisterInfo("ADCH", "результат АЦП (ст.)", "adc"),
        0x06: RegisterInfo("ADCSRA", "управление/статус АЦП", "adc"),
        0x07: RegisterInfo("ADMUX", "мультиплексор АЦП", "adc"),
        0x0D: RegisterInfo("USICR", "управление USI (SPI/I2C)", "spi"),
        0x0E: RegisterInfo("USISR", "статус USI", "spi"),
        0x0F: RegisterInfo("USIDR", "данные USI", "spi"),
        0x15: RegisterInfo("PCMSK", "маска Pin Change INT", "extint"),
        0x16: RegisterInfo("PINB", "входной регистр PORTB", "gpio_b", port_letter="B", port_kind="PIN"),
        0x17: RegisterInfo("DDRB", "направление PORTB (1=выход)", "gpio_b", port_letter="B", port_kind="DDR"),
        0x18: RegisterInfo("PORTB", "выход/подтяжка PORTB", "gpio_b", port_letter="B", port_kind="PORT"),
        0x1C: RegisterInfo("EECR", "управление EEPROM", "eeprom"),
        0x1D: RegisterInfo("EEDR", "данные EEPROM", "eeprom"),
        0x1E: RegisterInfo("EEARL", "адрес EEPROM (мл.)", "eeprom"),
        0x21: RegisterInfo("WDTCR", "сторожевой таймер (WDT)", "wdt"),
        0x26: RegisterInfo("CLKPR", "предделитель тактовой частоты", "cpu"),
        0x2A: RegisterInfo("TCCR0A", "управление Timer0 A", "timer0"),
        0x2D: RegisterInfo("OCR0B", "сравнение Timer0 B", "timer0"),
        0x2E: RegisterInfo("TCNT1", "счётчик Timer1", "timer1"),
        0x2F: RegisterInfo("OCR1C", "TOP Timer1", "timer1"),
        0x30: RegisterInfo("TCCR1", "управление Timer1", "timer1"),
        0x32: RegisterInfo("TCNT0", "счётчик Timer0", "timer0"),
        0x33: RegisterInfo("TCCR0B", "управление Timer0 B", "timer0"),
        0x38: RegisterInfo("TIFR", "флаги прерываний таймеров", "timer0"),
        0x39: RegisterInfo("TIMSK", "маска прерываний таймеров", "timer0"),
        0x3B: RegisterInfo("GIMSK", "маска внешних прерываний", "extint"),
        0x3D: RegisterInfo("SPL", "указатель стека (мл.)", "cpu", verbose_only=True),
        0x3E: RegisterInfo("SPH", "указатель стека (ст.)", "cpu", verbose_only=True),
        0x3F: RegisterInfo("SREG", "регистр статуса CPU", "cpu", verbose_only=True),
    }
    return io, {}


def _build_m4809_maps() -> Tuple[Dict[int, RegisterInfo], Dict[int, RegisterInfo]]:
    # megaAVR 0-series (AVRxt): I/O и RAM-адреса совпадают (без смещения +0x20)
    io: Dict[int, RegisterInfo] = {
        0x34: RegisterInfo("CPU_CCP", "защита конфигурации (CCP)", "cpu"),
        0x3D: RegisterInfo("CPU_SPL", "указатель стека (мл.)", "cpu", verbose_only=True),
        0x3E: RegisterInfo("CPU_SPH", "указатель стека (ст.)", "cpu", verbose_only=True),
        0x3F: RegisterInfo("CPU_SREG", "регистр статуса CPU", "cpu", verbose_only=True),
    }
    for idx, letter in enumerate(("A", "B", "C", "D", "E", "F")):
        b = idx * 4
        io[b + 0] = RegisterInfo(f"VPORT{letter}_DIR", f"направление VPORT{letter}", f"gpio_{letter.lower()}", port_letter=letter, port_kind="DDR")
        io[b + 1] = RegisterInfo(f"VPORT{letter}_OUT", f"выход VPORT{letter}", f"gpio_{letter.lower()}", port_letter=letter, port_kind="PORT")
        io[b + 2] = RegisterInfo(f"VPORT{letter}_IN", f"вход VPORT{letter}", f"gpio_{letter.lower()}", port_letter=letter, port_kind="PIN")
        io[b + 3] = RegisterInfo(f"VPORT{letter}_INTFLAGS", f"флаги прерываний VPORT{letter}", "extint")
    mem: Dict[int, RegisterInfo] = dict(io)
    mem.update({
        0x0100: RegisterInfo("WDT_CTRLA", "сторожевой таймер (WDT)", "wdt"),
        0x0600: RegisterInfo("ADC0_CTRLA", "управление АЦП0", "adc"),
        0x0606: RegisterInfo("ADC0_MUXPOS", "входной канал АЦП0", "adc"),
        0x0608: RegisterInfo("ADC0_COMMAND", "запуск преобразования АЦП0", "adc"),
        0x0610: RegisterInfo("ADC0_RESL", "результат АЦП0 (мл.)", "adc"),
        0x0611: RegisterInfo("ADC0_RESH", "результат АЦП0 (ст.)", "adc"),
        0x0800: RegisterInfo("USART0_RXDATAL", "приём UART0", "uart0"),
        0x0802: RegisterInfo("USART0_TXDATAL", "передача UART0", "uart0"),
        0x0804: RegisterInfo("USART0_STATUS", "статус UART0", "uart0"),
        0x0806: RegisterInfo("USART0_CTRLB", "управление UART0 B", "uart0"),
        0x0808: RegisterInfo("USART0_BAUDL", "скорость UART0 (мл.)", "uart0"),
        0x0809: RegisterInfo("USART0_BAUDH", "скорость UART0 (ст.)", "uart0"),
        0x0820: RegisterInfo("USART1_RXDATAL", "приём UART1", "uart1"),
        0x0822: RegisterInfo("USART1_TXDATAL", "передача UART1", "uart1"),
        0x0840: RegisterInfo("USART2_RXDATAL", "приём UART2", "uart2"),
        0x0842: RegisterInfo("USART2_TXDATAL", "передача UART2", "uart2"),
        0x0860: RegisterInfo("USART3_RXDATAL", "приём UART3", "uart3"),
        0x0862: RegisterInfo("USART3_TXDATAL", "передача UART3", "uart3"),
        0x08A0: RegisterInfo("TWI0_MCTRLA", "управление I2C0 Master", "i2c"),
        0x08C0: RegisterInfo("SPI0_CTRLA", "управление SPI0", "spi"),
        0x0A00: RegisterInfo("TCA0_CTRLA", "управление таймером TCA0", "timer0"),
    })
    return io, mem


# Имена ключевых битов (reg_name -> {bit_index: bit_name})
COMMON_BIT_NAMES: Dict[str, Dict[int, str]] = {
    "SREG": {0: "C", 1: "Z", 2: "N", 3: "V", 4: "S", 5: "H", 6: "T", 7: "I (Global INT)"},
    "EECR": {0: "EERE (read)", 1: "EEPE (write)", 2: "EEMPE (master wr)", 3: "EERIE"},
    "SPSR": {0: "SPI2X", 6: "WCOL", 7: "SPIF (done)"},
    "SPCR": {0: "SPR0", 1: "SPR1", 4: "MSTR", 5: "DORD", 6: "SPE (enable)", 7: "SPIE"},
    "ADCSRA": {0: "ADPS0", 1: "ADPS1", 2: "ADPS2", 3: "ADIE", 4: "ADIF", 5: "ADATE", 6: "ADSC (start)", 7: "ADEN (enable)"},
    "ADMUX": {5: "ADLAR", 6: "REFS0", 7: "REFS1"},
    "TWCR": {0: "TWIE", 2: "TWEN", 4: "TWSTO", 5: "TWSTA", 6: "TWEA", 7: "TWINT"},
    "WDTCSR": {0: "WDP0", 1: "WDP1", 2: "WDP2", 3: "WDE", 4: "WDCE", 5: "WDP3", 6: "WDIE", 7: "WDIF"},
    "WDTCR": {0: "WDP0", 1: "WDP1", 2: "WDP2", 3: "WDE", 4: "WDCE", 5: "WDP3", 6: "WDIE", 7: "WDIF"},
    "TCCR0A": {0: "WGM00", 1: "WGM01", 4: "COM0B0", 5: "COM0B1", 6: "COM0A0", 7: "COM0A1"},
    "TCCR0B": {0: "CS00", 1: "CS01", 2: "CS02", 3: "WGM02"},
    "TCCR1A": {0: "WGM10", 1: "WGM11", 4: "COM1B0", 5: "COM1B1", 6: "COM1A0", 7: "COM1A1"},
    "TCCR1B": {0: "CS10", 1: "CS11", 2: "CS12", 3: "WGM12", 4: "WGM13", 6: "ICES1", 7: "ICNC1"},
    "TCCR2A": {0: "WGM20", 1: "WGM21", 4: "COM2B0", 5: "COM2B1", 6: "COM2A0", 7: "COM2A1"},
    "TCCR2B": {0: "CS20", 1: "CS21", 2: "CS22", 3: "WGM22"},
    "TIMSK0": {0: "TOIE0", 1: "OCIE0A", 2: "OCIE0B"},
    "TIMSK1": {0: "TOIE1", 1: "OCIE1A", 2: "OCIE1B", 5: "ICIE1"},
    "TIMSK2": {0: "TOIE2", 1: "OCIE2A", 2: "OCIE2B"},
    "TIFR0": {0: "TOV0", 1: "OCF0A", 2: "OCF0B"},
    "TIFR1": {0: "TOV1", 1: "OCF1A", 2: "OCF1B", 5: "ICF1"},
    "TIFR2": {0: "TOV2", 1: "OCF2A", 2: "OCF2B"},
    "PCICR": {0: "PCIE0", 1: "PCIE1", 2: "PCIE2"},
    "EICRA": {0: "ISC00", 1: "ISC01", 2: "ISC10", 3: "ISC11"},
    "EIMSK": {0: "INT0", 1: "INT1", 2: "INT2", 3: "INT3"},
    "MCUCR": {0: "IVCE", 1: "IVSEL", 4: "PUD", 5: "BODSE", 6: "BODS"},
}
for _ti in (3, 4, 5):
    COMMON_BIT_NAMES[f"TCCR{_ti}A"] = {0: f"WGM{_ti}0", 1: f"WGM{_ti}1", 4: f"COM{_ti}B0", 5: f"COM{_ti}B1", 6: f"COM{_ti}A0", 7: f"COM{_ti}A1"}
    COMMON_BIT_NAMES[f"TCCR{_ti}B"] = {0: f"CS{_ti}0", 1: f"CS{_ti}1", 2: f"CS{_ti}2", 3: f"WGM{_ti}2", 4: f"WGM{_ti}3"}
    COMMON_BIT_NAMES[f"TIMSK{_ti}"] = {0: f"TOIE{_ti}", 1: f"OCIE{_ti}A", 2: f"OCIE{_ti}B", 3: f"OCIE{_ti}C", 5: f"ICIE{_ti}"}
for _ui in range(4):
    COMMON_BIT_NAMES[f"UCSR{_ui}A"] = {1: f"U2X{_ui}", 5: f"UDRE{_ui} (tx empty)", 6: f"TXC{_ui}", 7: f"RXC{_ui} (rx ready)"}
    COMMON_BIT_NAMES[f"UCSR{_ui}B"] = {3: f"TXEN{_ui}", 4: f"RXEN{_ui}", 5: f"UDRIE{_ui}", 6: f"TXCIE{_ui}", 7: f"RXCIE{_ui}"}
    COMMON_BIT_NAMES[f"UCSR{_ui}C"] = {1: f"UCSZ{_ui}0", 2: f"UCSZ{_ui}1", 3: f"USBS{_ui}", 4: f"UPM{_ui}0", 5: f"UPM{_ui}1", 6: f"UMSEL{_ui}0", 7: f"UMSEL{_ui}1"}

_TMR_PRESCALE_STD = {0: "stopped", 1: "/1", 2: "/8", 3: "/64", 4: "/256", 5: "/1024", 6: "ext↓", 7: "ext↑"}
_TMR_PRESCALE_T2 = {0: "stopped", 1: "/1", 2: "/8", 3: "/32", 4: "/64", 5: "/128", 6: "/256", 7: "/1024"}
_ADC_PRESCALE = {0: 2, 1: 2, 2: 4, 3: 8, 4: 16, 5: 32, 6: 64, 7: 128}
_WDT_PERIOD_MS = {0: 16, 1: 32, 2: 64, 3: 125, 4: 250, 5: 500, 6: 1000, 7: 2000, 8: 4000, 9: 8000}


# Распиновка Arduino: (port_letter, bit) -> читаемое имя пина
_PINMAP_UNO_NANO: Dict[Tuple[str, int], str] = {
    **{("D", i): f"D{i}" for i in range(8)},
    **{("B", i): f"D{i + 8}" for i in range(6)},
    **{("C", i): f"A{i}" for i in range(6)},
}
_PINMAP_UNO_NANO[("B", 5)] = "D13 / LED_BUILTIN"
_PINMAP_UNO_NANO[("D", 0)] = "D0 / RX"
_PINMAP_UNO_NANO[("D", 1)] = "D1 / TX"

_PINMAP_MEGA: Dict[Tuple[str, int], str] = {
    ("E", 0): "D0 / RX0", ("E", 1): "D1 / TX0", ("E", 4): "D2", ("E", 5): "D3",
    ("G", 5): "D4", ("E", 3): "D5", ("H", 3): "D6", ("H", 4): "D7",
    ("H", 5): "D8", ("H", 6): "D9", ("B", 4): "D10", ("B", 5): "D11",
    ("B", 6): "D12", ("B", 7): "D13 / LED_BUILTIN",
    ("J", 1): "D14 / TX3", ("J", 0): "D15 / RX3",
    ("H", 1): "D16 / TX2", ("H", 0): "D17 / RX2",
    ("D", 3): "D18 / TX1", ("D", 2): "D19 / RX1",
    ("D", 1): "D20 / SDA", ("D", 0): "D21 / SCL",
    **{("A", i): f"D{22 + i}" for i in range(8)},
    **{("C", 7 - i): f"D{30 + i}" for i in range(8)},
    ("D", 7): "D38", ("G", 2): "D39", ("G", 1): "D40", ("G", 0): "D41",
    **{("L", 7 - i): f"D{42 + i}" for i in range(8)},
    ("B", 3): "D50 / MISO", ("B", 2): "D51 / MOSI", ("B", 1): "D52 / SCK", ("B", 0): "D53 / SS",
    **{("F", i): f"A{i}" for i in range(8)},
    **{("K", i): f"A{8 + i}" for i in range(8)},
}

_PINMAP_LEONARDO: Dict[Tuple[str, int], str] = {
    ("D", 2): "D0 / RX1", ("D", 3): "D1 / TX1", ("D", 1): "D2 / SDA", ("D", 0): "D3 / SCL",
    ("D", 4): "D4", ("C", 6): "D5", ("D", 7): "D6", ("E", 6): "D7",
    ("B", 4): "D8", ("B", 5): "D9", ("B", 6): "D10", ("B", 7): "D11",
    ("D", 6): "D12", ("C", 7): "D13 / LED_BUILTIN",
    ("F", 7): "A0", ("F", 6): "A1", ("F", 5): "A2", ("F", 4): "A3", ("F", 1): "A4", ("F", 0): "A5",
}

_PINMAP_TINY85: Dict[Tuple[str, int], str] = {
    ("B", 0): "PB0 / MOSI / SDA", ("B", 1): "PB1 / MISO / LED",
    ("B", 2): "PB2 / SCK / SCL", ("B", 3): "PB3 / A3", ("B", 4): "PB4 / A2", ("B", 5): "PB5 / RESET",
}

_PINMAP_NANO_EVERY: Dict[Tuple[str, int], str] = {
    ("E", 2): "D13 / LED_BUILTIN", ("C", 5): "D0 / RX", ("C", 4): "D1 / TX",
    ("A", 0): "D2", ("F", 5): "D3", ("C", 6): "D4", ("B", 2): "D5",
    ("F", 4): "D6", ("A", 1): "D7", ("E", 3): "D8", ("B", 0): "D9",
    ("B", 1): "D10", ("E", 0): "D11 / MOSI", ("E", 1): "D12 / MISO",
}


def _select_pinmap(mcu_type: str, board_id: Optional[str] = None) -> Dict[Tuple[str, int], str]:
    bid = (board_id or "").lower()
    mcu = (mcu_type or "").lower()
    if bid in ("mega_2560", "mega_1280") or mcu in ("atmega2560", "atmega1280"):
        return _PINMAP_MEGA
    if bid in ("leonardo", "micro", "pro_micro_3v3") or mcu == "atmega32u4":
        return _PINMAP_LEONARDO
    if bid.startswith("attiny85") or mcu == "attiny85":
        return _PINMAP_TINY85
    if bid in ("nano_every", "uno_wifi_r2") or mcu == "atmega4809":
        return _PINMAP_NANO_EVERY
    if mcu in ("atmega328p", "atmega328pb", "atmega168p", "atmega8"):
        return _PINMAP_UNO_NANO
    return {}


_SFR_DEFINE_RE = re.compile(
    r"^\s*#\s*define\s+([A-Z][A-Z0-9_]{1,24})\s+_SFR_(IO|MEM)(?:8|16)\s*\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)"
)


def parse_avr_io_header(header_path: Path) -> Tuple[Dict[int, str], Dict[int, str]]:
    """Извлекает `_SFR_IO8`/`_SFR_MEM8` из заголовочного файла `avr/io*.h`."""
    io_names: Dict[int, str] = {}
    mem_names: Dict[int, str] = {}
    try:
        text = header_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return io_names, mem_names
    for line in text.splitlines():
        m = _SFR_DEFINE_RE.match(line)
        if not m:
            continue
        name, space, raw_addr = m.groups()
        addr = int(raw_addr, 0)
        if space == "IO" and addr not in io_names:
            io_names[addr] = name
        elif space == "MEM" and addr not in mem_names:
            mem_names[addr] = name
    return io_names, mem_names


def _find_io_header(mcu_type: str, toolchain_bin_dir: Optional[Path]) -> Optional[Path]:
    hdr_name = _MCU_IO_HEADER.get((mcu_type or "").lower())
    if not hdr_name or toolchain_bin_dir is None:
        return None
    bin_p = Path(toolchain_bin_dir)
    if bin_p.is_file():
        bin_p = bin_p.parent
    root = bin_p.parent
    for cand in (
        root / "avr" / "include" / "avr" / hdr_name,
        root / "include" / "avr" / hdr_name,
        root.parent / "avr" / "include" / "avr" / hdr_name,
    ):
        if cand.is_file():
            return cand
    return None


@dataclass
class HardwareDefs:
    mcu_type: str
    io_regs: Dict[int, RegisterInfo] = field(default_factory=dict)
    mem_regs: Dict[int, RegisterInfo] = field(default_factory=dict)
    pin_map: Dict[Tuple[str, int], str] = field(default_factory=dict)
    extra_bit_names: Dict[str, Dict[int, str]] = field(default_factory=dict)
    sram_start: int = 0x0100
    sram_end: int = 0x0900
    io_mem_offset: int = 0x20  # 0x00 для AVRxt (ATmega4809)

    def lookup_io(self, addr: int) -> Optional[RegisterInfo]:
        return self.io_regs.get(int(addr))

    def lookup_mem(self, addr: int) -> Optional[RegisterInfo]:
        a = int(addr)
        if a in self.mem_regs:
            return self.mem_regs[a]
        if self.io_mem_offset and self.io_mem_offset <= a < self.io_mem_offset + 0x40:
            return self.io_regs.get(a - self.io_mem_offset)
        return None

    def is_sram(self, addr: int) -> bool:
        return self.sram_start <= int(addr) < self.sram_end

    def pin_label(self, port_letter: str, bit: int) -> str:
        return self.pin_map.get((port_letter.upper(), int(bit)), "")

    def bit_label(self, reg_info: RegisterInfo, bit: int) -> str:
        b = int(bit)
        if reg_info.port_letter and 0 <= b <= 7:
            prefix = "DD" if reg_info.port_kind == "DDR" else reg_info.port_kind
            bname = f"{prefix}{reg_info.port_letter}{b}"
            pin = self.pin_label(reg_info.port_letter, b)
            return f"{bname} ({pin})" if pin else bname
        bmap = self.extra_bit_names.get(reg_info.name) or COMMON_BIT_NAMES.get(reg_info.name)
        if bmap and b in bmap:
            return bmap[b]
        return f"bit{b}"

    def format_bitmask(self, reg_info: RegisterInfo, value: int, *, f_cpu: int = 0) -> str:
        """Расшифровывает 8-битную константу, записываемую в SFR (биты, предделитель, UART-кадр)."""
        val = int(value) & 0xFF
        name = reg_info.name
        extras: List[str] = []

        if name in ("TCCR0B", "TCCR1B", "TCCR3B", "TCCR4B", "TCCR5B"):
            ps = _TMR_PRESCALE_STD.get(val & 0x07, "")
            if ps:
                extras.append(f"prescaler {ps}")
        elif name == "TCCR2B":
            ps = _TMR_PRESCALE_T2.get(val & 0x07, "")
            if ps:
                extras.append(f"prescaler {ps}")
        elif name == "ADCSRA":
            div = _ADC_PRESCALE[val & 0x07]
            if f_cpu > 0:
                extras.append(f"ADC /{div} ({f_cpu / (div * 1000.0):.0f} kHz)")
            else:
                extras.append(f"ADC /{div}")
        elif len(name) == 6 and name.startswith("UCSR") and name.endswith("C") and (val & 0xC0) == 0:
            dbits = 5 + ((val >> 1) & 0x03)
            par_code = (val >> 4) & 0x03
            par = {0: "N", 2: "E", 3: "O"}.get(par_code, "?")
            sbits = 2 if (val & 0x08) else 1
            extras.append(f"{dbits}{par}{sbits}")
        elif name in ("WDTCSR", "WDTCR") and (val & 0x48):
            wdp = (val & 0x07) | ((val >> 2) & 0x08)
            ms = _WDT_PERIOD_MS.get(wdp)
            if ms is not None:
                extras.append(f"~{ms // 1000} s" if ms >= 1000 else f"~{ms} ms")

        if val == 0:
            return f"0x00 ({', '.join(extras)})" if extras else "0x00"

        bits_txt: List[str] = []
        if reg_info.port_letter:
            prefix = "DD" if reg_info.port_kind == "DDR" else reg_info.port_kind
            for b in range(7, -1, -1):
                if val & (1 << b):
                    pin = self.pin_label(reg_info.port_letter, b)
                    short_pin = pin.split(" / ")[0] if pin else ""
                    bits_txt.append(f"{prefix}{reg_info.port_letter}{b} [{short_pin}]" if short_pin else f"{prefix}{reg_info.port_letter}{b}")
        else:
            bmap = self.extra_bit_names.get(name) or COMMON_BIT_NAMES.get(name)
            if bmap:
                for b in range(7, -1, -1):
                    if val & (1 << b):
                        raw_lbl = bmap.get(b)
                        if raw_lbl:
                            bits_txt.append(raw_lbl.split(" (", 1)[0])
                        else:
                            bits_txt.append(f"bit{b}")

        parts: List[str] = []
        if bits_txt:
            parts.append("|".join(bits_txt))
        if extras:
            parts.append(", ".join(extras))
        return f"0x{val:02X} ({'; '.join(parts)})" if parts else f"0x{val:02X}"

    def to_register_maps(self) -> Tuple[Dict[int, str], Dict[int, str]]:
        """Возвращает (io_addr -> name, mem_addr -> name) для визуальной подмены в overlay."""
        io_m = {a: info.name for a, info in self.io_regs.items()}
        mem_m = {a: info.name for a, info in self.mem_regs.items()}
        if self.io_mem_offset:
            for a, info in self.io_regs.items():
                mem_m.setdefault(a + self.io_mem_offset, info.name)
        return io_m, mem_m


def _infer_peripheral(name: str) -> str:
    up = name.upper()
    if up.startswith(("UCSR", "UBRR", "UDR", "USART")):
        m = re.search(r"(\d)", up)
        return f"uart{m.group(1)}" if m else "uart0"
    if up.startswith(("TCCR", "TCNT", "OCR", "ICR", "TIMSK", "TIFR", "TCA", "TCB")):
        m = re.search(r"(\d)", up)
        return f"timer{m.group(1)}" if m else "timer0"
    if up.startswith(("ADC", "ADMUX", "DIDR")):
        return "adc"
    if up.startswith(("SPCR", "SPSR", "SPDR", "SPI")):
        return "spi"
    if up.startswith(("TW",)):
        return "i2c"
    if up.startswith(("EE",)):
        return "eeprom"
    if up.startswith(("WDT",)):
        return "wdt"
    if up.startswith(("PORT", "DDR", "PIN")) and len(up) <= 5:
        return f"gpio_{up[-1].lower()}"
    return ""


@functools.lru_cache(maxsize=32)
def get_hardware_defs(
    mcu_type: str,
    board_id: Optional[str] = None,
    toolchain_bin_dir: Optional[str] = None,
) -> HardwareDefs:
    """Возвращает словарь SFR/пинов для AVR (для неизвестного МК — пустой безопасный объект)."""
    mcu = (mcu_type or "").lower()
    if mcu in ("atmega328p", "atmega168p"):
        io, mem = _build_m328_io(), _build_m328_mem()
        offset = 0x20
    elif mcu == "atmega328pb":
        io, mem = _build_m328_io(), _build_m328_mem()
        _port_triplet(io, 0x0C, "E")
        _add_usart(mem, 0xC8, 1)
        mem.update({
            0xAC: RegisterInfo("SPCR1", "управление SPI1", "spi1"),
            0xAD: RegisterInfo("SPSR1", "статус SPI1", "spi1"),
            0xAE: RegisterInfo("SPDR1", "данные SPI1", "spi1"),
        })
        offset = 0x20
    elif mcu in ("atmega2560", "atmega1280"):
        io, mem = _build_m2560_maps()
        offset = 0x20
    elif mcu == "atmega32u4":
        io, mem = _build_m32u4_maps()
        offset = 0x20
    elif mcu == "atmega8":
        io, mem = _build_m8_maps()
        offset = 0x20
    elif mcu == "attiny85":
        io, mem = _build_tn85_maps()
        offset = 0x20
    elif mcu == "atmega4809":
        io, mem = _build_m4809_maps()
        offset = 0x00
    else:
        return HardwareDefs(mcu_type=mcu, sram_start=0, sram_end=0, io_mem_offset=0)

    # Дополняем редкими регистрами из avr/io*.h (если установлен avr-gcc)
    hdr = _find_io_header(mcu, Path(toolchain_bin_dir) if toolchain_bin_dir else None)
    if hdr is not None:
        hdr_io, hdr_mem = parse_avr_io_header(hdr)
        for a, nm in hdr_io.items():
            io.setdefault(a, RegisterInfo(nm, f"SFR из {hdr.name}", _infer_peripheral(nm)))
        for a, nm in hdr_mem.items():
            mem.setdefault(a, RegisterInfo(nm, f"SFR из {hdr.name}", _infer_peripheral(nm)))

    s_start, s_size = AVR_SRAM_BOUNDS.get(mcu, (0x0100, 2048))
    return HardwareDefs(
        mcu_type=mcu,
        io_regs=io,
        mem_regs=mem,
        pin_map=_select_pinmap(mcu, board_id),
        sram_start=s_start,
        sram_end=s_start + s_size,
        io_mem_offset=offset,
    )
