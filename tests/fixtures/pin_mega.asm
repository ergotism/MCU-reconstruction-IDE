; ==========================================================================
; RECONSTRUCTED GNU ASSEMBLY DUMP (MCU RECONSTRUCTION IDE)
; Source: avr-gcc 7.3.0 -Os build of pin_mega.c (atmega2560, 16 MHz)
; Target: ATMEGA2560 (avr6)
; ==========================================================================
.section .text,"ax",@progbits
.global __vectors
.global reset_handler

__vectors:

__vectors_start:
    jmp reset_handler  ; 0x0000: 0c 94 80 00  ; Vector 0x0000: RESET
    jmp ISR_INT0  ; 0x0004: 0c 94 94 00  ; Vector 0x0004: INT0
    jmp ISR_INT0  ; 0x0008: 0c 94 94 00  ; Vector 0x0008: INT1
    jmp ISR_INT0  ; 0x000C: 0c 94 94 00  ; Vector 0x000C: INT2
    jmp ISR_INT0  ; 0x0010: 0c 94 94 00  ; Vector 0x0010: INT3
    jmp ISR_INT4  ; 0x0014: 0c 94 96 00  ; Vector 0x0014: INT4
    jmp ISR_INT0  ; 0x0018: 0c 94 94 00  ; Vector 0x0018: INT5
    jmp ISR_INT0  ; 0x001C: 0c 94 94 00  ; Vector 0x001C: INT6
    jmp ISR_INT0  ; 0x0020: 0c 94 94 00  ; Vector 0x0020: INT7
    jmp ISR_INT0  ; 0x0024: 0c 94 94 00  ; Vector 0x0024: PCINT0
    jmp ISR_INT0  ; 0x0028: 0c 94 94 00  ; Vector 0x0028: PCINT1
    jmp ISR_PCINT2  ; 0x002C: 0c 94 b2 00  ; Vector 0x002C: PCINT2
    jmp ISR_INT0  ; 0x0030: 0c 94 94 00  ; Vector 0x0030: WDT
    jmp ISR_INT0  ; 0x0034: 0c 94 94 00  ; Vector 0x0034: TIMER2_COMPA
    jmp ISR_INT0  ; 0x0038: 0c 94 94 00  ; Vector 0x0038: TIMER2_COMPB
    jmp ISR_INT0  ; 0x003C: 0c 94 94 00  ; Vector 0x003C: TIMER2_OVF
    jmp ISR_INT0  ; 0x0040: 0c 94 94 00  ; Vector 0x0040: TIMER1_CAPT
    jmp ISR_INT0  ; 0x0044: 0c 94 94 00  ; Vector 0x0044: TIMER1_COMPA
    jmp ISR_INT0  ; 0x0048: 0c 94 94 00  ; Vector 0x0048: TIMER1_COMPB
    jmp ISR_INT0  ; 0x004C: 0c 94 94 00  ; Vector 0x004C: TIMER1_COMPC
    jmp ISR_INT0  ; 0x0050: 0c 94 94 00  ; Vector 0x0050: TIMER1_OVF
    jmp ISR_INT0  ; 0x0054: 0c 94 94 00  ; Vector 0x0054: TIMER0_COMPA
    jmp ISR_INT0  ; 0x0058: 0c 94 94 00  ; Vector 0x0058: TIMER0_COMPB
    jmp ISR_INT0  ; 0x005C: 0c 94 94 00  ; Vector 0x005C: TIMER0_OVF
    jmp ISR_INT0  ; 0x0060: 0c 94 94 00  ; Vector 0x0060: SPI_STC
    jmp ISR_INT0  ; 0x0064: 0c 94 94 00  ; Vector 0x0064: USART0_RX
    jmp ISR_INT0  ; 0x0068: 0c 94 94 00  ; Vector 0x0068: USART0_UDRE
    jmp ISR_INT0  ; 0x006C: 0c 94 94 00  ; Vector 0x006C: USART0_TX
    jmp ISR_INT0  ; 0x0070: 0c 94 94 00  ; Vector 0x0070: ANALOG_COMP
    jmp ISR_INT0  ; 0x0074: 0c 94 94 00  ; Vector 0x0074: ADC
    jmp ISR_INT0  ; 0x0078: 0c 94 94 00  ; Vector 0x0078: EE_READY
    jmp ISR_INT0  ; 0x007C: 0c 94 94 00  ; Vector 0x007C: TIMER3_CAPT
    jmp ISR_INT0  ; 0x0080: 0c 94 94 00  ; Vector 0x0080: TIMER3_COMPA
    jmp ISR_INT0  ; 0x0084: 0c 94 94 00  ; Vector 0x0084: TIMER3_COMPB
    jmp ISR_INT0  ; 0x0088: 0c 94 94 00  ; Vector 0x0088: TIMER3_COMPC
    jmp ISR_INT0  ; 0x008C: 0c 94 94 00  ; Vector 0x008C: TIMER3_OVF
    jmp ISR_INT0  ; 0x0090: 0c 94 94 00  ; Vector 0x0090: USART1_RX
    jmp ISR_INT0  ; 0x0094: 0c 94 94 00  ; Vector 0x0094: USART1_UDRE
    jmp ISR_INT0  ; 0x0098: 0c 94 94 00  ; Vector 0x0098: USART1_TX
    jmp ISR_INT0  ; 0x009C: 0c 94 94 00  ; Vector 0x009C: TWI
    jmp ISR_INT0  ; 0x00A0: 0c 94 94 00  ; Vector 0x00A0: SPM_READY
    jmp ISR_INT0  ; 0x00A4: 0c 94 94 00  ; Vector 0x00A4: TIMER4_CAPT
    jmp ISR_INT0  ; 0x00A8: 0c 94 94 00  ; Vector 0x00A8: TIMER4_COMPA
    jmp ISR_INT0  ; 0x00AC: 0c 94 94 00  ; Vector 0x00AC: TIMER4_COMPB
    jmp ISR_INT0  ; 0x00B0: 0c 94 94 00  ; Vector 0x00B0: TIMER4_COMPC
    jmp ISR_INT0  ; 0x00B4: 0c 94 94 00  ; Vector 0x00B4: TIMER4_OVF
    jmp ISR_INT0  ; 0x00B8: 0c 94 94 00  ; Vector 0x00B8: TIMER5_CAPT
    jmp ISR_INT0  ; 0x00BC: 0c 94 94 00  ; Vector 0x00BC: TIMER5_COMPA
    jmp ISR_INT0  ; 0x00C0: 0c 94 94 00  ; Vector 0x00C0: TIMER5_COMPB
    jmp ISR_INT0  ; 0x00C4: 0c 94 94 00  ; Vector 0x00C4: TIMER5_COMPC
    jmp ISR_INT0  ; 0x00C8: 0c 94 94 00  ; Vector 0x00C8: TIMER5_OVF
    jmp ISR_INT0  ; 0x00CC: 0c 94 94 00  ; Vector 0x00CC: USART2_RX
    jmp ISR_INT0  ; 0x00D0: 0c 94 94 00  ; Vector 0x00D0: USART2_UDRE
    jmp ISR_INT0  ; 0x00D4: 0c 94 94 00  ; Vector 0x00D4: USART2_TX
    jmp ISR_INT0  ; 0x00D8: 0c 94 94 00  ; Vector 0x00D8: USART3_RX
    jmp ISR_INT0  ; 0x00DC: 0c 94 94 00  ; Vector 0x00DC: USART3_UDRE
    jmp ISR_INT0  ; 0x00E0: 0c 94 94 00  ; Vector 0x00E0: USART3_TX
    jmp loc_023c  ; 0x00E4: 0c 94 1e 01
    jmp loc_021c  ; 0x00E8: 0c 94 0e 01
    jmp loc_0238  ; 0x00EC: 0c 94 1c 01
    jmp loc_022c  ; 0x00F0: 0c 94 16 01
    jmp loc_0208  ; 0x00F4: 0c 94 04 01
    jmp loc_0210  ; 0x00F8: 0c 94 08 01
    jmp loc_020c  ; 0x00FC: 0c 94 06 01

reset_handler:
    eor r1, r1  ; 0x0100: 11 24
    out 0x3f, r1  ; 0x0102: 1f be
    ldi r28, 0xFF  ; 0x0104: cf ef
    ldi r29, 0x21  ; 0x0106: d1 e2
    out 0x3e, r29  ; 0x0108: de bf
    out 0x3d, r28  ; 0x010A: cd bf
    ldi r16, 0x00  ; 0x010C: 00 e0
    out 0x3c, r16  ; 0x010E: 0c bf
    ldi r18, 0x02  ; 0x0110: 22 e0
    ldi r26, 0x00  ; 0x0112: a0 e0
    ldi r27, 0x02  ; 0x0114: b2 e0
    rjmp loc_011a  ; 0x0116: 01 c0

loc_0118:
    st X+, r1  ; 0x0118: 1d 92

loc_011a:
    cpi r26, 0x01  ; 0x011A: a1 30
    cpc r27, r18  ; 0x011C: b2 07
    brne loc_0118  ; 0x011E: e1 f7
    call sub_0182  ; 0x0120: 0e 94 c1 00
    jmp loc_0250  ; 0x0124: 0c 94 28 01

ISR_INT0:
    jmp __vectors_start  ; 0x0128: 0c 94 00 00

ISR_INT4:
    push r1  ; 0x012C: 1f 92
    push r0  ; 0x012E: 0f 92
    in r0, 0x3f  ; 0x0130: 0f b6
    push r0  ; 0x0132: 0f 92
    eor r1, r1  ; 0x0134: 11 24
    in r0, 0x3b  ; 0x0136: 0b b6
    push r0  ; 0x0138: 0f 92
    push r24  ; 0x013A: 8f 93
    push r25  ; 0x013C: 9f 93
    push r30  ; 0x013E: ef 93
    push r31  ; 0x0140: ff 93
    ldi r30, 0x02  ; 0x0142: e2 e0
    ldi r31, 0x01  ; 0x0144: f1 e0
    ld r24, Z  ; 0x0146: 80 81
    ldi r25, 0x08  ; 0x0148: 98 e0
    eor r24, r25  ; 0x014A: 89 27
    st Z, r24  ; 0x014C: 80 83
    pop r31  ; 0x014E: ff 91
    pop r30  ; 0x0150: ef 91
    pop r25  ; 0x0152: 9f 91
    pop r24  ; 0x0154: 8f 91
    pop r0  ; 0x0156: 0f 90
    out 0x3b, r0  ; 0x0158: 0b be
    pop r0  ; 0x015A: 0f 90
    out 0x3f, r0  ; 0x015C: 0f be
    pop r0  ; 0x015E: 0f 90
    pop r1  ; 0x0160: 1f 90
    reti  ; 0x0162: 18 95

ISR_PCINT2:
    push r1  ; 0x0164: 1f 92
    push r0  ; 0x0166: 0f 92
    in r0, 0x3f  ; 0x0168: 0f b6
    push r0  ; 0x016A: 0f 92
    eor r1, r1  ; 0x016C: 11 24
    push r24  ; 0x016E: 8f 93
    ldi r24, 0x01  ; 0x0170: 81 e0
    sts 0x0200, r24  ; 0x0172: 80 93 00 02
    pop r24  ; 0x0176: 8f 91
    pop r0  ; 0x0178: 0f 90
    out 0x3f, r0  ; 0x017A: 0f be
    pop r0  ; 0x017C: 0f 90
    pop r1  ; 0x017E: 1f 90
    reti  ; 0x0180: 18 95

sub_0182:
    sbi 0x0a, 7  ; 0x0182: 57 9a
    lds r24, 0x0101  ; 0x0184: 80 91 01 01
    ori r24, 0x08  ; 0x0188: 88 60
    sts 0x0101, r24  ; 0x018A: 80 93 01 01
    lds r24, 0x010A  ; 0x018E: 80 91 0a 01
    ori r24, 0x08  ; 0x0192: 88 60
    sts 0x010A, r24  ; 0x0194: 80 93 0a 01
    ldi r24, 0x18  ; 0x0198: 88 e1
    sts 0x0131, r24  ; 0x019A: 80 93 31 01
    ldi r24, 0x81  ; 0x019E: 81 e8
    sts 0x0120, r24  ; 0x01A0: 80 93 20 01
    ldi r24, 0x0A  ; 0x01A4: 8a e0
    ldi r25, 0x00  ; 0x01A6: 90 e0
    sts 0x0129, r25  ; 0x01A8: 90 93 29 01
    sts 0x0128, r24  ; 0x01AC: 80 93 28 01
    ldi r24, 0x01  ; 0x01B0: 81 e0
    sts 0x006A, r24  ; 0x01B2: 80 93 6a 00
    ldi r24, 0x10  ; 0x01B6: 80 e1
    out 0x1d, r24  ; 0x01B8: 8d bb
    ldi r24, 0x02  ; 0x01BA: 82 e0
    sts 0x006D, r24  ; 0x01BC: 80 93 6d 00
    ldi r24, 0x04  ; 0x01C0: 84 e0
    sts 0x0068, r24  ; 0x01C2: 80 93 68 00
    ldi r24, 0x42  ; 0x01C6: 82 e4
    sts 0x007C, r24  ; 0x01C8: 80 93 7c 00
    ldi r24, 0x08  ; 0x01CC: 88 e0
    sts 0x007B, r24  ; 0x01CE: 80 93 7b 00
    ldi r24, 0xC7  ; 0x01D2: 87 ec
    sts 0x007A, r24  ; 0x01D4: 80 93 7a 00
    sei  ; 0x01D8: 78 94
    ldi r25, 0x03  ; 0x01DA: 93 e0

loc_01dc:
    lds r24, 0x0130  ; 0x01DC: 80 91 30 01
    sbrs r24, 7  ; 0x01E0: 87 ff
    rjmp loc_01dc  ; 0x01E2: fc cf
    lds r30, 0x0136  ; 0x01E4: e0 91 36 01
    cpi r30, 0x07  ; 0x01E8: e7 30
    brcc loc_01dc  ; 0x01EA: c0 f7
    ldi r31, 0x00  ; 0x01EC: f0 e0
    eor r24, r24  ; 0x01EE: 88 27
    subi r30, 0x03  ; 0x01F0: e3 50
    sbci r31, 0xFF  ; 0x01F2: ff 4f
    sbci r24, 0xFF  ; 0x01F4: 8f 4f
    jmp loc_0240  ; 0x01F6: 0c 94 20 01
    movw r0, r8  ; 0x01FA: 04 01
    movw r0, r12  ; 0x01FC: 06 01
    movw r0, r16  ; 0x01FE: 08 01
    movw r0, r28  ; 0x0200: 0e 01
    movw r2, r12  ; 0x0202: 16 01
    movw r2, r24  ; 0x0204: 1c 01
    movw r2, r28  ; 0x0206: 1e 01

loc_0208:
    sbi 0x0b, 7  ; 0x0208: 5f 9a
    rjmp loc_01dc  ; 0x020A: e8 cf

loc_020c:
    cbi 0x0b, 7  ; 0x020C: 5f 98
    rjmp loc_01dc  ; 0x020E: e6 cf

loc_0210:
    lds r24, 0x010B  ; 0x0210: 80 91 0b 01
    ori r24, 0x01  ; 0x0214: 81 60
    sts 0x010B, r24  ; 0x0216: 80 93 0b 01
    rjmp loc_01dc  ; 0x021A: e0 cf

loc_021c:
    lds r24, 0x010B  ; 0x021C: 80 91 0b 01
    ori r24, 0x02  ; 0x0220: 82 60
    sts 0x010B, r24  ; 0x0222: 80 93 0b 01
    sts 0x0200, r25  ; 0x0226: 90 93 00 02
    rjmp loc_01dc  ; 0x022A: d8 cf

loc_022c:
    lds r24, 0x0105  ; 0x022C: 80 91 05 01
    ori r24, 0x02  ; 0x0230: 82 60
    sts 0x0105, r24  ; 0x0232: 80 93 05 01
    rjmp loc_01dc  ; 0x0236: d2 cf

loc_0238:
    sbi 0x0e, 3  ; 0x0238: 73 9a
    rjmp loc_01dc  ; 0x023A: d0 cf

loc_023c:
    sbi 0x14, 5  ; 0x023C: a5 9a
    rjmp loc_01dc  ; 0x023E: ce cf

loc_0240:
    add r30, r30  ; 0x0240: ee 0f
    adc r31, r31  ; 0x0242: ff 1f
    adc r24, r24  ; 0x0244: 88 1f
    out 0x3b, r24  ; 0x0246: 8b bf
    elpm r0, Z+  ; 0x0248: 07 90
    elpm r31, Z  ; 0x024A: f6 91
    mov r30, r0  ; 0x024C: e0 2d
    eijmp  ; 0x024E: 19 94

loc_0250:
    cli  ; 0x0250: f8 94

loc_0252:
    rjmp loc_0252  ; 0x0252: ff cf
