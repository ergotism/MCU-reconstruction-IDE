; ==========================================================================
; RECONSTRUCTED GNU ASSEMBLY DUMP (MCU RECONSTRUCTION IDE)
; Source: avr-gcc 7.3.0 -Os build of ir_timer_table.cpp (atmega328p, 16 MHz)
; Target: ATMEGA328P (avr5)
; ==========================================================================
.section .text,"ax",@progbits
.global __vectors
.global reset_handler

__vectors:

__vectors_start:
    jmp reset_handler  ; 0x0000: 0c 94 36 00  ; Vector 0x0000: RESET
    jmp ISR_INT0  ; 0x0004: 0c 94 48 00  ; Vector 0x0004: INT0
    jmp ISR_INT0  ; 0x0008: 0c 94 48 00  ; Vector 0x0008: INT1
    jmp ISR_INT0  ; 0x000C: 0c 94 48 00  ; Vector 0x000C: PCINT0
    jmp ISR_INT0  ; 0x0010: 0c 94 48 00  ; Vector 0x0010: PCINT1
    jmp ISR_INT0  ; 0x0014: 0c 94 48 00  ; Vector 0x0014: PCINT2
    jmp ISR_INT0  ; 0x0018: 0c 94 48 00  ; Vector 0x0018: WDT
    jmp ISR_TIMER2_COMPA  ; 0x001C: 0c 94 4a 00  ; Vector 0x001C: TIMER2_COMPA
    jmp ISR_INT0  ; 0x0020: 0c 94 48 00  ; Vector 0x0020: TIMER2_COMPB
    jmp ISR_INT0  ; 0x0024: 0c 94 48 00  ; Vector 0x0024: TIMER2_OVF
    jmp ISR_INT0  ; 0x0028: 0c 94 48 00  ; Vector 0x0028: TIMER1_CAPT
    jmp ISR_INT0  ; 0x002C: 0c 94 48 00  ; Vector 0x002C: TIMER1_COMPA
    jmp ISR_INT0  ; 0x0030: 0c 94 48 00  ; Vector 0x0030: TIMER1_COMPB
    jmp ISR_INT0  ; 0x0034: 0c 94 48 00  ; Vector 0x0034: TIMER1_OVF
    jmp ISR_INT0  ; 0x0038: 0c 94 48 00  ; Vector 0x0038: TIMER0_COMPA
    jmp ISR_INT0  ; 0x003C: 0c 94 48 00  ; Vector 0x003C: TIMER0_COMPB
    jmp ISR_INT0  ; 0x0040: 0c 94 48 00  ; Vector 0x0040: TIMER0_OVF
    jmp ISR_INT0  ; 0x0044: 0c 94 48 00  ; Vector 0x0044: SPI_STC
    jmp ISR_INT0  ; 0x0048: 0c 94 48 00  ; Vector 0x0048: USART_RX
    jmp ISR_INT0  ; 0x004C: 0c 94 48 00  ; Vector 0x004C: USART_UDRE
    jmp ISR_INT0  ; 0x0050: 0c 94 48 00  ; Vector 0x0050: USART_TX
    jmp ISR_INT0  ; 0x0054: 0c 94 48 00  ; Vector 0x0054: ADC
    jmp ISR_INT0  ; 0x0058: 0c 94 48 00  ; Vector 0x0058: EE_READY
    jmp ISR_INT0  ; 0x005C: 0c 94 48 00  ; Vector 0x005C: ANALOG_COMP
    jmp ISR_INT0  ; 0x0060: 0c 94 48 00  ; Vector 0x0060: TWI
    jmp ISR_INT0  ; 0x0064: 0c 94 48 00  ; Vector 0x0064: SPM_READY
    muls r16, r17  ; 0x0068: 01 02
    sbc r0, r4  ; 0x006A: 04 08

reset_handler:
    eor r1, r1  ; 0x006C: 11 24
    out 0x3f, r1  ; 0x006E: 1f be
    ldi r28, 0xFF  ; 0x0070: cf ef
    ldi r29, 0x08  ; 0x0072: d8 e0
    out 0x3e, r29  ; 0x0074: de bf
    out 0x3d, r28  ; 0x0076: cd bf
    ldi r18, 0x01  ; 0x0078: 21 e0
    ldi r26, 0x00  ; 0x007A: a0 e0
    ldi r27, 0x01  ; 0x007C: b1 e0
    rjmp loc_0082  ; 0x007E: 01 c0

loc_0080:
    st X+, r1  ; 0x0080: 1d 92

loc_0082:
    cpi r26, 0x01  ; 0x0082: a1 30
    cpc r27, r18  ; 0x0084: b2 07
    brne loc_0080  ; 0x0086: e1 f7
    call sub_00c4  ; 0x0088: 0e 94 62 00
    jmp loc_00fa  ; 0x008C: 0c 94 7d 00

ISR_INT0:
    jmp __vectors_start  ; 0x0090: 0c 94 00 00

ISR_TIMER2_COMPA:
    push r1  ; 0x0094: 1f 92
    push r0  ; 0x0096: 0f 92
    in r0, 0x3f  ; 0x0098: 0f b6
    push r0  ; 0x009A: 0f 92
    eor r1, r1  ; 0x009C: 11 24
    push r24  ; 0x009E: 8f 93
    lds r24, 0x0100  ; 0x00A0: 80 91 00 01
    subi r24, 0xFF  ; 0x00A4: 8f 5f
    sts 0x0100, r24  ; 0x00A6: 80 93 00 01
    pop r24  ; 0x00AA: 8f 91
    pop r0  ; 0x00AC: 0f 90
    out 0x3f, r0  ; 0x00AE: 0f be
    pop r0  ; 0x00B0: 0f 90
    pop r1  ; 0x00B2: 1f 90
    reti  ; 0x00B4: 18 95

sub_00b6:
    andi r24, 0x03  ; 0x00B6: 83 70
    mov r30, r24  ; 0x00B8: e8 2f
    ldi r31, 0x00  ; 0x00BA: f0 e0
    subi r30, 0x98  ; 0x00BC: e8 59
    sbci r31, 0xFF  ; 0x00BE: ff 4f
    lpm r24, Z  ; 0x00C0: 84 91
    ret  ; 0x00C2: 08 95

sub_00c4:
    ldi r24, 0x0F  ; 0x00C4: 8f e0
    out 0x04, r24  ; 0x00C6: 84 b9
    ldi r24, 0x02  ; 0x00C8: 82 e0
    sts 0x00B0, r24  ; 0x00CA: 80 93 b0 00
    ldi r25, 0xF9  ; 0x00CE: 99 ef
    sts 0x00B3, r25  ; 0x00D0: 90 93 b3 00
    sts 0x0070, r24  ; 0x00D4: 80 93 70 00
    ldi r24, 0x04  ; 0x00D8: 84 e0
    sts 0x00B1, r24  ; 0x00DA: 80 93 b1 00
    sei  ; 0x00DE: 78 94
    ldi r28, 0x00  ; 0x00E0: c0 e0

loc_00e2:
    mov r24, r28  ; 0x00E2: 8c 2f
    call sub_00b6  ; 0x00E4: 0e 94 5b 00
    out 0x05, r24  ; 0x00E8: 85 b9

loc_00ea:
    lds r24, 0x0100  ; 0x00EA: 80 91 00 01
    cpi r24, 0x0A  ; 0x00EE: 8a 30
    brcs loc_00ea  ; 0x00F0: e0 f3
    sts 0x0100, r1  ; 0x00F2: 10 92 00 01
    subi r28, 0xFF  ; 0x00F6: cf 5f
    rjmp loc_00e2  ; 0x00F8: f4 cf

loc_00fa:
    cli  ; 0x00FA: f8 94

loc_00fc:
    rjmp loc_00fc  ; 0x00FC: ff cf
