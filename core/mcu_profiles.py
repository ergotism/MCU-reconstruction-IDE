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


def parse_avr_lock_bits(lock_byte: int) -> dict:
    lb_mode = lock_byte & 0x03

    is_read_protected = (lb_mode == 0x00)
    is_write_protected = (lb_mode in [0x00, 0x02])

    status_str = "No Protection (Read/Write OK)"
    if lb_mode == 0x02:
        status_str = "Write Protection Active (Further programming disabled)"
    elif lb_mode == 0x00:
        status_str = "READOUT PROTECTION ACTIVE (Flash read locked)"

    return {
        "raw_value": hex(lock_byte),
        "mode": 3 if lb_mode == 0 else (2 if lb_mode == 2 else 1),
        "is_read_protected": is_read_protected,
        "is_write_protected": is_write_protected,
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
        "flash_size": 32 * 1024,
        "eeprom_size": 1024,
        "signature": [0x1E, 0x95, 0x0F],
        "vectors": ATMEGA328P_VECTORS,
        "lock_bit_parser": lambda byte_val: parse_avr_lock_bits(byte_val),
    }
}