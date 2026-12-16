# core/mcu_profiles.py
"""
Профили микроконтроллеров и автомобильных/промышленных ЭБУ.
Сохраняет полную обратную совместимость ключей для ATmega328P и добавляет
метаданные для многоархитектурных бэкендов (ARM Cortex-M, RISC-V, TriCore, PowerPC).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

ATMEGA328P_VECTORS = {
    0x0000: "RESET",
    0x0004: "INT0",
    0x0008: "INT1",
    0x000C: "PCINT0",
    0x0010: "PCINT1",
    0x0014: "PCINT2",
    0x0018: "WDT",
    0x001C: "TIMER2_COMPA",
    0x0020: "TIMER2_COMPB",
    0x0024: "TIMER2_OVF",
    0x0028: "TIMER1_CAPT",
    0x002C: "TIMER1_COMPA",
    0x0030: "TIMER1_COMPB",
    0x0034: "TIMER1_OVF",
    0x0038: "TIMER0_COMPA",
    0x003C: "TIMER0_COMPB",
    0x0040: "TIMER0_OVF",
    0x0044: "SPI_STC",
    0x0048: "USART_RX",
    0x004C: "USART_UDRE",
    0x0050: "USART_TX",
    0x0054: "ADC",
    0x0058: "EE_READY",
    0x005C: "ANALOG_COMP",
    0x0060: "TWI",
    0x0064: "SPM_READY",
}

ATMEGA2560_VECTORS = {
    0x0000: "RESET",
    0x0004: "INT0",
    0x0008: "INT1",
    0x000C: "INT2",
    0x0010: "INT3",
    0x0014: "INT4",
    0x0018: "INT5",
    0x001C: "INT6",
    0x0020: "INT7",
    0x0024: "PCINT0",
    0x0028: "PCINT1",
    0x002C: "PCINT2",
    0x0030: "WDT",
    0x0034: "TIMER2_COMPA",
    0x003C: "TIMER2_OVF",
    0x0044: "TIMER1_COMPA",
    0x0050: "TIMER1_OVF",
    0x0054: "TIMER0_COMPA",
    0x005C: "TIMER0_OVF",
    0x0060: "SPI_STC",
    0x0064: "USART0_RX",
    0x006C: "USART0_TX",
    0x0074: "ADC",
    0x009C: "TWI",
}

ATTINY85_VECTORS = {
    0x0000: "RESET",
    0x0002: "INT0",
    0x0004: "PCINT0",
    0x0006: "TIMER1_COMPA",
    0x0008: "TIMER1_OVF",
    0x000A: "TIMER0_OVF",
    0x000C: "EE_RDY",
    0x000E: "ANA_COMP",
    0x0010: "ADC",
    0x0012: "TIMER1_COMPB",
    0x0014: "TIMER0_COMPA",
    0x0016: "TIMER0_COMPB",
    0x0018: "WDT",
    0x001A: "USI_START",
    0x001C: "USI_OVF",
}

CORTEX_M_CORE_VECTORS = {
    0x00: "Initial_SP",
    0x04: "Reset_Handler",
    0x08: "NMI_Handler",
    0x0C: "HardFault_Handler",
    0x10: "MemManage_Handler",
    0x14: "BusFault_Handler",
    0x18: "UsageFault_Handler",
    0x2C: "SVC_Handler",
    0x30: "DebugMon_Handler",
    0x38: "PendSV_Handler",
    0x3C: "SysTick_Handler",
}

_BLB_MODE_MAP = {
    0x03: (1, "No SPM/LPM restrictions"),
    0x02: (2, "SPM write prohibited"),
    0x00: (3, "SPM write & cross-section LPM prohibited"),
    0x01: (4, "Cross-section LPM prohibited"),
}


def parse_avr_lock_bits(lock_byte: int) -> dict:
    """
    Декодирует байт Lock-битов AVR (ATmega328P datasheet, разд. 27.1):
    - биты 1:0 (LB2:LB1): общая защита Flash/EEPROM (0b01 — зарезервировано);
    - биты 3:2 (BLB02:BLB01): защита секции приложения;
    - биты 5:4 (BLB12:BLB11): защита секции бутлоадера.
    """
    byte_val = int(lock_byte) & 0xFF
    lb_mode = byte_val & 0x03
    blb0_bits = (byte_val >> 2) & 0x03
    blb1_bits = (byte_val >> 4) & 0x03

    is_reserved = lb_mode == 0x01
    is_read_protected = lb_mode == 0x00
    is_write_protected = lb_mode in (0x00, 0x02)

    if lb_mode == 0x03:
        mode: int | None = 1
        status_str = "No Protection (Read/Write OK)"
    elif lb_mode == 0x02:
        mode = 2
        status_str = "Write Protection Active (Further programming disabled)"
    elif lb_mode == 0x00:
        mode = 3
        status_str = "READOUT PROTECTION ACTIVE (Flash read/verify locked)"
    else:
        mode = None
        status_str = "RESERVED / INVALID LB2:LB1=0b01 (verify via ISP programmer)"

    blb0_mode, blb0_desc = _BLB_MODE_MAP[blb0_bits]
    blb1_mode, blb1_desc = _BLB_MODE_MAP[blb1_bits]

    return {
        "raw_value": hex(byte_val),
        "mode": mode,
        "is_reserved": is_reserved,
        "is_read_protected": is_read_protected,
        "is_write_protected": is_write_protected,
        "blb0_mode": blb0_mode,
        "blb0_description": blb0_desc,
        "blb1_mode": blb1_mode,
        "blb1_description": blb1_desc,
        "description": status_str,
    }


MCU_PROFILES: Dict[str, Dict[str, Any]] = {
    "atmega328p": {
        "name": "ATmega328P (Arduino Uno / Nano / Pro Mini)",
        "category": "avr",
        "architecture": "avr",
        "avr_arch": "avr5",
        "ld_emulation": "avr5",
        "gcc_mcu": "atmega328p",
        "avrdude_part": "m328p",
        "endianness": "little",
        "word_size": 8,
        "address_bits": 16,
        "default_base_addr": 0x0000,
        "f_cpu": 16_000_000,
        "flash_size": 32 * 1024,
        "sram_size": 2048,
        "eeprom_size": 1024,
        "has_efuse": True,
        "signature": [0x1E, 0x95, 0x0F],
        "vectors": ATMEGA328P_VECTORS,
        "lock_bit_parser": parse_avr_lock_bits,
        "preferred_backends": ["avr", "capstone", "rizin", "ghidra"],
        "supports_round_trip": True,
        "rizin_arch": ("avr", 16),
        "ghidra_lang": "avr8:LE:16:atmega256",
        "memory_map": [
            {"name": "flash", "start": 0x0000, "end": 0x8000, "kind": "flash"},
            {"name": "sram", "start": 0x0100, "end": 0x0900, "kind": "ram"},
        ],
    },
    "atmega2560": {
        "name": "ATmega2560 (Arduino Mega 2560)",
        "category": "avr",
        "architecture": "avr",
        "avr_arch": "avr6",
        "ld_emulation": "avr6",
        "gcc_mcu": "atmega2560",
        "avrdude_part": "m2560",
        "endianness": "little",
        "word_size": 8,
        "address_bits": 24,
        "default_base_addr": 0x0000,
        "f_cpu": 16_000_000,
        "flash_size": 256 * 1024,
        "sram_size": 8192,
        "eeprom_size": 4096,
        "has_efuse": True,
        "signature": [0x1E, 0x98, 0x01],
        "vectors": ATMEGA2560_VECTORS,
        "lock_bit_parser": parse_avr_lock_bits,
        "preferred_backends": ["avr", "capstone", "rizin", "ghidra"],
        "supports_round_trip": True,
        "rizin_arch": ("avr", 16),
        "ghidra_lang": "avr8:LE:24:xmega",
        "memory_map": [
            {"name": "flash", "start": 0x00000, "end": 0x40000, "kind": "flash"},
            {"name": "sram", "start": 0x0200, "end": 0x2200, "kind": "ram"},
        ],
    },
    "attiny85": {
        "name": "ATtiny85 (AVR 8-bit)",
        "category": "avr",
        "architecture": "avr",
        "avr_arch": "avr25",
        "ld_emulation": "avr25",
        "gcc_mcu": "attiny85",
        "avrdude_part": "t85",
        "endianness": "little",
        "word_size": 8,
        "address_bits": 16,
        "default_base_addr": 0x0000,
        "f_cpu": 8_000_000,
        "flash_size": 8 * 1024,
        "sram_size": 512,
        "eeprom_size": 512,
        "has_efuse": True,
        "signature": [0x1E, 0x93, 0x0B],
        "vectors": ATTINY85_VECTORS,
        "lock_bit_parser": parse_avr_lock_bits,
        "preferred_backends": ["avr", "capstone", "rizin"],
        "supports_round_trip": True,
        "rizin_arch": ("avr", 16),
        "ghidra_lang": "avr8:LE:16:default",
        "memory_map": [
            {"name": "flash", "start": 0x0000, "end": 0x2000, "kind": "flash"},
            {"name": "sram", "start": 0x0060, "end": 0x0260, "kind": "ram"},
        ],
    },
    "stm32f103c8": {
        "name": "STM32F103C8 (ARM Cortex-M3 / Blue Pill)",
        "category": "arm_cortex_m",
        "architecture": "arm",
        "arch_variant": "cortex-m3",
        "endianness": "little",
        "word_size": 32,
        "address_bits": 32,
        "default_base_addr": 0x0800_0000,
        "f_cpu": 72_000_000,
        "flash_size": 64 * 1024,
        "sram_size": 20 * 1024,
        "eeprom_size": 0,
        "vectors": CORTEX_M_CORE_VECTORS,
        "cortex_m_vectors": True,
        "lock_bit_parser": None,
        "objdump_prefixes": ["arm-none-eabi", "arm-linux-gnueabi", "arm-linux-gnueabihf"],
        "objdump_arch": "arm",
        "objdump_extra_args": ["-M", "force-thumb"],
        "capstone_spec": ("arm", "thumb"),
        "rizin_arch": ("arm", 16),
        "rizin_cpu": "cortex",
        "ghidra_lang": "ARM:LE:32:Cortex",
        "preferred_backends": ["objdump", "capstone", "rizin", "ghidra"],
        "supports_round_trip": False,
        "memory_map": [
            {"name": "flash", "start": 0x0800_0000, "end": 0x0801_0000, "kind": "flash"},
            {"name": "sram", "start": 0x2000_0000, "end": 0x2000_5000, "kind": "ram"},
            {"name": "periph", "start": 0x4000_0000, "end": 0x6000_0000, "kind": "mmio"},
        ],
    },
    "stm32f407vg": {
        "name": "STM32F407VG (ARM Cortex-M4F / Discovery)",
        "category": "arm_cortex_m",
        "architecture": "arm",
        "arch_variant": "cortex-m4",
        "endianness": "little",
        "word_size": 32,
        "address_bits": 32,
        "default_base_addr": 0x0800_0000,
        "f_cpu": 168_000_000,
        "flash_size": 1024 * 1024,
        "sram_size": 192 * 1024,
        "eeprom_size": 0,
        "vectors": CORTEX_M_CORE_VECTORS,
        "cortex_m_vectors": True,
        "lock_bit_parser": None,
        "objdump_prefixes": ["arm-none-eabi", "arm-linux-gnueabihf"],
        "objdump_arch": "arm",
        "objdump_extra_args": ["-M", "force-thumb"],
        "capstone_spec": ("arm", "thumb"),
        "rizin_arch": ("arm", 16),
        "rizin_cpu": "cortex",
        "ghidra_lang": "ARM:LE:32:Cortex",
        "preferred_backends": ["objdump", "capstone", "rizin", "ghidra"],
        "supports_round_trip": False,
        "memory_map": [
            {"name": "flash", "start": 0x0800_0000, "end": 0x0810_0000, "kind": "flash"},
            {"name": "ccmram", "start": 0x1000_0000, "end": 0x1001_0000, "kind": "ram"},
            {"name": "sram", "start": 0x2000_0000, "end": 0x2002_0000, "kind": "ram"},
            {"name": "periph", "start": 0x4000_0000, "end": 0x6000_0000, "kind": "mmio"},
        ],
    },
    "esp32c3": {
        "name": "ESP32-C3 (RISC-V RV32IMC)",
        "category": "riscv",
        "architecture": "riscv",
        "arch_variant": "rv32imc",
        "endianness": "little",
        "word_size": 32,
        "address_bits": 32,
        "default_base_addr": 0x4200_0000,
        "f_cpu": 160_000_000,
        "flash_size": 4 * 1024 * 1024,
        "sram_size": 400 * 1024,
        "eeprom_size": 0,
        "vectors": {},
        "lock_bit_parser": None,
        "objdump_prefixes": ["riscv32-esp-elf", "riscv32-unknown-elf", "riscv64-unknown-elf"],
        "objdump_arch": "riscv:rv32",
        "objdump_extra_args": [],
        "capstone_spec": ("riscv", "riscv32"),
        "rizin_arch": ("riscv", 32),
        "ghidra_lang": "RISCV:LE:32:RV32IMC",
        "preferred_backends": ["objdump", "capstone", "rizin", "ghidra"],
        "supports_round_trip": False,
        "memory_map": [
            {"name": "irom", "start": 0x4200_0000, "end": 0x4240_0000, "kind": "flash"},
            {"name": "sram", "start": 0x3FC8_0000, "end": 0x3FCE_0000, "kind": "ram"},
        ],
    },
    "tc1796_ecu": {
        "name": "Infineon TriCore TC1796 (ECU Bosch MED17/EDC17)",
        "category": "ecu",
        "architecture": "tricore",
        "arch_variant": "tc1.3",
        "endianness": "little",
        "word_size": 32,
        "address_bits": 32,
        "default_base_addr": 0x8000_0000,
        "f_cpu": 150_000_000,
        "flash_size": 2 * 1024 * 1024,
        "sram_size": 192 * 1024,
        "eeprom_size": 128 * 1024,
        "vectors": {},
        "lock_bit_parser": None,
        "objdump_prefixes": ["tricore-elf", "tricore"],
        "objdump_arch": "tricore",
        "objdump_extra_args": [],
        "capstone_spec": ("tricore", "tc130"),
        "rizin_arch": ("tricore", 32),
        "ghidra_lang": "tricore:LE:32:tc179x",
        "preferred_backends": ["rizin", "objdump", "capstone", "ghidra"],
        "supports_round_trip": False,
        "memory_map": [
            {"name": "pflash", "start": 0x8000_0000, "end": 0x8020_0000, "kind": "flash"},
            {"name": "dflash", "start": 0xAFE0_0000, "end": 0xAFE2_0000, "kind": "eeprom"},
            {"name": "spram", "start": 0xC000_0000, "end": 0xC000_C000, "kind": "ram"},
            {"name": "sfr", "start": 0xF000_0000, "end": 0xF800_0000, "kind": "mmio"},
        ],
    },
    "mpc5554_ecu": {
        "name": "NXP MPC5554 (PowerPC e200z6 / ECU MED9)",
        "category": "ecu",
        "architecture": "ppc",
        "arch_variant": "e200z6",
        "endianness": "big",
        "word_size": 32,
        "address_bits": 32,
        "default_base_addr": 0x0000_0000,
        "f_cpu": 132_000_000,
        "flash_size": 2 * 1024 * 1024,
        "sram_size": 64 * 1024,
        "eeprom_size": 0,
        "vectors": {},
        "lock_bit_parser": None,
        "objdump_prefixes": ["powerpc-eabi", "powerpc-none-eabi", "powerpc-linux-gnu"],
        "objdump_arch": "powerpc:common",
        "objdump_extra_args": ["-EB"],
        "capstone_spec": ("ppc", "ppc32_be"),
        "rizin_arch": ("ppc", 32),
        "ghidra_lang": "PowerPC:BE:32:e200",
        "preferred_backends": ["rizin", "objdump", "capstone", "ghidra"],
        "supports_round_trip": False,
        "memory_map": [
            {"name": "flash", "start": 0x0000_0000, "end": 0x0020_0000, "kind": "flash"},
            {"name": "sram", "start": 0x4000_0000, "end": 0x4001_0000, "kind": "ram"},
            {"name": "periph_a", "start": 0xC3F0_0000, "end": 0xC400_0000, "kind": "mmio"},
            {"name": "periph_b", "start": 0xFFF0_0000, "end": 0xFFFF_FFFF, "kind": "mmio"},
        ],
    },
}


def get_mcu_profile(mcu_type: str) -> Optional[Dict[str, Any]]:
    return MCU_PROFILES.get(mcu_type)


def list_mcu_profiles(architecture: Optional[str] = None) -> List[Dict[str, Any]]:
    result = []
    for key, prof in MCU_PROFILES.items():
        if architecture and prof.get("architecture") != architecture:
            continue
        item = dict(prof)
        item["id"] = key
        result.append(item)
    return result


def get_mcu_architectures() -> List[str]:
    return sorted({str(p.get("architecture", "unknown")) for p in MCU_PROFILES.values()})
