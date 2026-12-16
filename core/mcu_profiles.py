# core/mcu_profiles.py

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


MCU_PROFILES = {
    "atmega328p": {
        "name": "ATmega328P (Arduino Uno / Nano / Pro Mini)",
        "architecture": "avr",
        "avr_arch": "avr5",
        "ld_emulation": "avr5",
        "gcc_mcu": "atmega328p",      # Имя для avr-gcc / avr-g++
        "avrdude_part": "m328p",      # Имя для avrdude
        "f_cpu": 16000000,
        "flash_size": 32 * 1024,
        "sram_size": 2048,
        "eeprom_size": 1024,
        "has_efuse": True,
        "signature": [0x1E, 0x95, 0x0F],
        "vectors": ATMEGA328P_VECTORS,
        "lock_bit_parser": parse_avr_lock_bits,
    }
}


def get_mcu_profile(mcu_type: str) -> dict | None:
    return MCU_PROFILES.get(mcu_type)
