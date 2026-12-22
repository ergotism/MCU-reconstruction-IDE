; ==========================================================================
; RECONSTRUCTED GNU ASSEMBLY DUMP (MCU RECONSTRUCTION IDE)
; Source: avr-gcc 7.3.0 -Os build of pin_table.cpp (atmega328p, 16 MHz)
; Target: ATMEGA328P (avr5)
; ==========================================================================
.section .text,"ax",@progbits
.global __vectors
.global reset_handler

__vectors:

__vectors_start:
    jmp reset_handler  ; 0x0000: 0c 94 4a 00  ; Vector 0x0000: RESET
    jmp ISR_INT0  ; 0x0004: 0c 94 67 00  ; Vector 0x0004: INT0
    jmp ISR_INT0  ; 0x0008: 0c 94 67 00  ; Vector 0x0008: INT1
    jmp ISR_INT0  ; 0x000C: 0c 94 67 00  ; Vector 0x000C: PCINT0
    jmp ISR_INT0  ; 0x0010: 0c 94 67 00  ; Vector 0x0010: PCINT1
    jmp ISR_INT0  ; 0x0014: 0c 94 67 00  ; Vector 0x0014: PCINT2
    jmp ISR_INT0  ; 0x0018: 0c 94 67 00  ; Vector 0x0018: WDT
    jmp ISR_TIMER2_COMPA  ; 0x001C: 0c 94 cb 00  ; Vector 0x001C: TIMER2_COMPA
    jmp ISR_INT0  ; 0x0020: 0c 94 67 00  ; Vector 0x0020: TIMER2_COMPB
    jmp ISR_INT0  ; 0x0024: 0c 94 67 00  ; Vector 0x0024: TIMER2_OVF
    jmp ISR_INT0  ; 0x0028: 0c 94 67 00  ; Vector 0x0028: TIMER1_CAPT
    jmp ISR_INT0  ; 0x002C: 0c 94 67 00  ; Vector 0x002C: TIMER1_COMPA
    jmp ISR_INT0  ; 0x0030: 0c 94 67 00  ; Vector 0x0030: TIMER1_COMPB
    jmp ISR_INT0  ; 0x0034: 0c 94 67 00  ; Vector 0x0034: TIMER1_OVF
    jmp ISR_INT0  ; 0x0038: 0c 94 67 00  ; Vector 0x0038: TIMER0_COMPA
    jmp ISR_INT0  ; 0x003C: 0c 94 67 00  ; Vector 0x003C: TIMER0_COMPB
    jmp ISR_INT0  ; 0x0040: 0c 94 67 00  ; Vector 0x0040: TIMER0_OVF
    jmp ISR_INT0  ; 0x0044: 0c 94 67 00  ; Vector 0x0044: SPI_STC
    jmp ISR_INT0  ; 0x0048: 0c 94 67 00  ; Vector 0x0048: USART_RX
    jmp ISR_INT0  ; 0x004C: 0c 94 67 00  ; Vector 0x004C: USART_UDRE
    jmp ISR_INT0  ; 0x0050: 0c 94 67 00  ; Vector 0x0050: USART_TX
    jmp ISR_INT0  ; 0x0054: 0c 94 67 00  ; Vector 0x0054: ADC
    jmp ISR_INT0  ; 0x0058: 0c 94 67 00  ; Vector 0x0058: EE_READY
    jmp ISR_INT0  ; 0x005C: 0c 94 67 00  ; Vector 0x005C: ANALOG_COMP
    jmp ISR_INT0  ; 0x0060: 0c 94 67 00  ; Vector 0x0060: TWI
    jmp ISR_INT0  ; 0x0064: 0c 94 67 00  ; Vector 0x0064: SPM_READY
    eor r2, r19  ; 0x0068: 23 26
    movw r4, r18  ; 0x006A: 29 01
    cpc r0, r2  ; 0x006C: 02 04
    cpse r0, r8  ; 0x006E: 08 10
    sbci r18, 0x00  ; 0x0070: 20 40
    movw r16, r0  ; 0x0072: 80 01
    cpc r0, r2  ; 0x0074: 02 04
    cpse r0, r8  ; 0x0076: 08 10
    movw r4, r0  ; 0x0078: 20 01
    cpc r0, r2  ; 0x007A: 02 04
    cpse r0, r8  ; 0x007C: 08 10
    muls r18, r16  ; 0x007E: 20 02
    muls r16, r18  ; 0x0080: 02 02
    muls r16, r18  ; 0x0082: 02 02
    muls r16, r18  ; 0x0084: 02 02
    .byte 0x02, 0x00  ; 0x0086: raw data (.word)
    nop  ; 0x0088: 00 00
    nop  ; 0x008A: 00 00
    movw r0, r0  ; 0x008C: 00 01
    movw r0, r2  ; 0x008E: 01 01
    movw r0, r2  ; 0x0090: 01 01
    .byte 0x01, 0x00  ; 0x0092: raw data (.word)

reset_handler:
    eor r1, r1  ; 0x0094: 11 24
    out 0x3f, r1  ; 0x0096: 1f be
    ldi r28, 0xFF  ; 0x0098: cf ef
    ldi r29, 0x08  ; 0x009A: d8 e0
    out 0x3e, r29  ; 0x009C: de bf
    out 0x3d, r28  ; 0x009E: cd bf
    ldi r17, 0x01  ; 0x00A0: 11 e0
    ldi r26, 0x00  ; 0x00A2: a0 e0
    ldi r27, 0x01  ; 0x00A4: b1 e0
    ldi r30, 0xAE  ; 0x00A6: ee ea
    ldi r31, 0x02  ; 0x00A8: f2 e0
    rjmp loc_00b0  ; 0x00AA: 02 c0

loc_00ac:
    lpm r0, Z+  ; 0x00AC: 05 90
    st X+, r0  ; 0x00AE: 0d 92

loc_00b0:
    cpi r26, 0x02  ; 0x00B0: a2 30
    cpc r27, r17  ; 0x00B2: b1 07
    brne loc_00ac  ; 0x00B4: d9 f7
    ldi r18, 0x01  ; 0x00B6: 21 e0
    ldi r26, 0x02  ; 0x00B8: a2 e0
    ldi r27, 0x01  ; 0x00BA: b1 e0
    rjmp loc_00c0  ; 0x00BC: 01 c0

loc_00be:
    st X+, r1  ; 0x00BE: 1d 92

loc_00c0:
    cpi r26, 0x05  ; 0x00C0: a5 30
    cpc r27, r18  ; 0x00C2: b2 07
    brne loc_00be  ; 0x00C4: e1 f7
    call sub_020a  ; 0x00C6: 0e 94 05 01
    jmp loc_02aa  ; 0x00CA: 0c 94 55 01

ISR_INT0:
    jmp __vectors_start  ; 0x00CE: 0c 94 00 00

sub_00d2:
    mov r30, r24  ; 0x00D2: e8 2f
    ldi r31, 0x00  ; 0x00D4: f0 e0
    subi r30, 0x81  ; 0x00D6: e1 58
    sbci r31, 0xFF  ; 0x00D8: ff 4f
    lpm r30, Z  ; 0x00DA: e4 91
    ldi r31, 0x00  ; 0x00DC: f0 e0
    subi r30, 0x98  ; 0x00DE: e8 59
    sbci r31, 0xFF  ; 0x00E0: ff 4f
    lpm r30, Z  ; 0x00E2: e4 91
    mov r24, r30  ; 0x00E4: 8e 2f
    ldi r25, 0x00  ; 0x00E6: 90 e0
    ret  ; 0x00E8: 08 95

sub_00ea:
    push r28  ; 0x00EA: cf 93
    push r29  ; 0x00EC: df 93
    mov r29, r22  ; 0x00EE: d6 2f
    mov r30, r24  ; 0x00F0: e8 2f
    ldi r31, 0x00  ; 0x00F2: f0 e0
    subi r30, 0x95  ; 0x00F4: e5 59
    sbci r31, 0xFF  ; 0x00F6: ff 4f
    lpm r28, Z  ; 0x00F8: c4 91
    call sub_00d2  ; 0x00FA: 0e 94 69 00
    movw r26, r24  ; 0x00FE: dc 01
    cpi r29, 0x01  ; 0x0100: d1 30
    brne loc_0116  ; 0x0102: 49 f4
    adiw r26, 0x01  ; 0x0104: 11 96
    ld r30, X  ; 0x0106: ec 91
    sbiw r26, 0x01  ; 0x0108: 11 97
    or r30, r28  ; 0x010A: ec 2b
    adiw r26, 0x01  ; 0x010C: 11 96
    st X, r30  ; 0x010E: ec 93

loc_0110:
    pop r29  ; 0x0110: df 91
    pop r28  ; 0x0112: cf 91
    ret  ; 0x0114: 08 95

loc_0116:
    adiw r26, 0x01  ; 0x0116: 11 96
    ld r25, X  ; 0x0118: 9c 91
    sbiw r26, 0x01  ; 0x011A: 11 97
    mov r24, r28  ; 0x011C: 8c 2f
    com r24  ; 0x011E: 80 95
    and r24, r25  ; 0x0120: 89 23
    adiw r26, 0x01  ; 0x0122: 11 96
    st X, r24  ; 0x0124: 8c 93
    sbiw r26, 0x01  ; 0x0126: 11 97
    cpi r29, 0x02  ; 0x0128: d2 30
    brne loc_0110  ; 0x012A: 91 f7
    adiw r26, 0x02  ; 0x012C: 12 96
    ld r30, X  ; 0x012E: ec 91
    sbiw r26, 0x02  ; 0x0130: 12 97
    or r30, r28  ; 0x0132: ec 2b
    adiw r26, 0x02  ; 0x0134: 12 96
    st X, r30  ; 0x0136: ec 93
    rjmp loc_0110  ; 0x0138: eb cf

sub_013a:
    push r28  ; 0x013A: cf 93
    push r29  ; 0x013C: df 93
    mov r29, r22  ; 0x013E: d6 2f
    mov r30, r24  ; 0x0140: e8 2f
    ldi r31, 0x00  ; 0x0142: f0 e0
    subi r30, 0x95  ; 0x0144: e5 59
    sbci r31, 0xFF  ; 0x0146: ff 4f
    lpm r28, Z  ; 0x0148: c4 91
    call sub_00d2  ; 0x014A: 0e 94 69 00
    movw r26, r24  ; 0x014E: dc 01
    and r29, r29  ; 0x0150: dd 23
    breq loc_0166  ; 0x0152: 49 f0
    adiw r26, 0x02  ; 0x0154: 12 96
    ld r30, X  ; 0x0156: ec 91
    sbiw r26, 0x02  ; 0x0158: 12 97
    or r30, r28  ; 0x015A: ec 2b

loc_015c:
    adiw r26, 0x02  ; 0x015C: 12 96
    st X, r30  ; 0x015E: ec 93
    pop r29  ; 0x0160: df 91
    pop r28  ; 0x0162: cf 91
    ret  ; 0x0164: 08 95

loc_0166:
    adiw r26, 0x02  ; 0x0166: 12 96
    ld r24, X  ; 0x0168: 8c 91
    sbiw r26, 0x02  ; 0x016A: 12 97
    mov r30, r28  ; 0x016C: ec 2f
    com r30  ; 0x016E: e0 95
    and r30, r24  ; 0x0170: e8 23
    rjmp loc_015c  ; 0x0172: f4 cf

sub_0174:
    push r28  ; 0x0174: cf 93
    mov r28, r24  ; 0x0176: c8 2f
    call sub_00d2  ; 0x0178: 0e 94 69 00
    movw r30, r24  ; 0x017C: fc 01
    ld r24, Z  ; 0x017E: 80 81
    mov r30, r28  ; 0x0180: ec 2f
    ldi r31, 0x00  ; 0x0182: f0 e0
    subi r30, 0x95  ; 0x0184: e5 59
    sbci r31, 0xFF  ; 0x0186: ff 4f
    lpm r30, Z  ; 0x0188: e4 91
    and r30, r24  ; 0x018A: e8 23
    ldi r24, 0x01  ; 0x018C: 81 e0
    brne loc_0192  ; 0x018E: 09 f4
    ldi r24, 0x00  ; 0x0190: 80 e0

loc_0192:
    pop r28  ; 0x0192: cf 91
    ret  ; 0x0194: 08 95

ISR_TIMER2_COMPA:
    push r1  ; 0x0196: 1f 92
    push r0  ; 0x0198: 0f 92
    in r0, 0x3f  ; 0x019A: 0f b6
    push r0  ; 0x019C: 0f 92
    eor r1, r1  ; 0x019E: 11 24
    push r18  ; 0x01A0: 2f 93
    push r19  ; 0x01A2: 3f 93
    push r20  ; 0x01A4: 4f 93
    push r21  ; 0x01A6: 5f 93
    push r22  ; 0x01A8: 6f 93
    push r23  ; 0x01AA: 7f 93
    push r24  ; 0x01AC: 8f 93
    push r25  ; 0x01AE: 9f 93
    push r26  ; 0x01B0: af 93
    push r27  ; 0x01B2: bf 93
    push r28  ; 0x01B4: cf 93
    push r30  ; 0x01B6: ef 93
    push r31  ; 0x01B8: ff 93
    lds r28, 0x0100  ; 0x01BA: c0 91 00 01
    cpi r28, 0xFF  ; 0x01BE: cf 3f
    breq loc_01d4  ; 0x01C0: 49 f0
    mov r24, r28  ; 0x01C2: 8c 2f
    call sub_0174  ; 0x01C4: 0e 94 ba 00
    ldi r22, 0x01  ; 0x01C8: 61 e0
    cpse r24, r1  ; 0x01CA: 81 11
    ldi r22, 0x00  ; 0x01CC: 60 e0
    mov r24, r28  ; 0x01CE: 8c 2f
    call sub_013a  ; 0x01D0: 0e 94 9d 00

loc_01d4:
    lds r30, 0x0103  ; 0x01D4: e0 91 03 01
    lds r31, 0x0104  ; 0x01D8: f0 91 04 01
    ld r24, Z  ; 0x01DC: 80 81
    lds r25, 0x0102  ; 0x01DE: 90 91 02 01
    eor r24, r25  ; 0x01E2: 89 27
    st Z, r24  ; 0x01E4: 80 83
    pop r31  ; 0x01E6: ff 91
    pop r30  ; 0x01E8: ef 91
    pop r28  ; 0x01EA: cf 91
    pop r27  ; 0x01EC: bf 91
    pop r26  ; 0x01EE: af 91
    pop r25  ; 0x01F0: 9f 91
    pop r24  ; 0x01F2: 8f 91
    pop r23  ; 0x01F4: 7f 91
    pop r22  ; 0x01F6: 6f 91
    pop r21  ; 0x01F8: 5f 91
    pop r20  ; 0x01FA: 4f 91
    pop r19  ; 0x01FC: 3f 91
    pop r18  ; 0x01FE: 2f 91
    pop r0  ; 0x0200: 0f 90
    out 0x3f, r0  ; 0x0202: 0f be
    pop r0  ; 0x0204: 0f 90
    pop r1  ; 0x0206: 1f 90
    reti  ; 0x0208: 18 95

sub_020a:
    ldi r22, 0x01  ; 0x020A: 61 e0
    ldi r24, 0x0D  ; 0x020C: 8d e0
    call sub_00ea  ; 0x020E: 0e 94 75 00
    ldi r22, 0x02  ; 0x0212: 62 e0
    ldi r24, 0x02  ; 0x0214: 82 e0
    call sub_00ea  ; 0x0216: 0e 94 75 00
    ldi r22, 0x01  ; 0x021A: 61 e0
    ldi r24, 0x09  ; 0x021C: 89 e0
    call sub_00ea  ; 0x021E: 0e 94 75 00
    ldi r22, 0x01  ; 0x0222: 61 e0
    ldi r24, 0x07  ; 0x0224: 87 e0
    call sub_00ea  ; 0x0226: 0e 94 75 00
    ldi r30, 0x72  ; 0x022A: e2 e7
    ldi r31, 0x00  ; 0x022C: f0 e0
    lpm r30, Z  ; 0x022E: e4 91
    sts 0x0102, r30  ; 0x0230: e0 93 02 01
    ldi r24, 0x07  ; 0x0234: 87 e0
    call sub_00d2  ; 0x0236: 0e 94 69 00
    adiw r24, 0x02  ; 0x023A: 02 96
    sts 0x0104, r25  ; 0x023C: 90 93 04 01
    sts 0x0103, r24  ; 0x0240: 80 93 03 01
    ldi r24, 0x09  ; 0x0244: 89 e0
    sts 0x0100, r24  ; 0x0246: 80 93 00 01
    sbi 0x04, 0  ; 0x024A: 20 9a
    ldi r24, 0x08  ; 0x024C: 88 e0
    sts 0x00C1, r24  ; 0x024E: 80 93 c1 00
    ldi r24, 0x02  ; 0x0252: 82 e0
    sts 0x00B0, r24  ; 0x0254: 80 93 b0 00
    ldi r25, 0xF9  ; 0x0258: 99 ef
    sts 0x00B3, r25  ; 0x025A: 90 93 b3 00
    sts 0x0070, r24  ; 0x025E: 80 93 70 00
    ldi r24, 0x04  ; 0x0262: 84 e0
    sts 0x00B1, r24  ; 0x0264: 80 93 b1 00
    sei  ; 0x0268: 78 94
    ldi r28, 0x01  ; 0x026A: c1 e0
    ldi r29, 0x43  ; 0x026C: d3 e4
    ldi r17, 0xC0  ; 0x026E: 10 ec

loc_0270:
    ldi r24, 0x02  ; 0x0270: 82 e0
    call sub_0174  ; 0x0272: 0e 94 ba 00
    mov r22, r24  ; 0x0276: 68 2f
    ldi r24, 0x0D  ; 0x0278: 8d e0
    call sub_013a  ; 0x027A: 0e 94 9d 00
    out 0x03, r28  ; 0x027E: c3 b9
    sts 0x007C, r29  ; 0x0280: d0 93 7c 00
    sts 0x007A, r17  ; 0x0284: 10 93 7a 00

loc_0288:
    lds r24, 0x007A  ; 0x0288: 80 91 7a 00
    sbrc r24, 6  ; 0x028C: 86 fd
    rjmp loc_0288  ; 0x028E: fc cf
    lds r24, 0x0078  ; 0x0290: 80 91 78 00
    ldi r22, 0x01  ; 0x0294: 61 e0
    andi r24, 0x07  ; 0x0296: 87 70
    call sub_013a  ; 0x0298: 0e 94 9d 00
    ldi r24, 0x3F  ; 0x029C: 8f e3
    ldi r25, 0x9C  ; 0x029E: 9c e9

loc_02a0:
    sbiw r24, 0x01  ; 0x02A0: 01 97
    brne loc_02a0  ; 0x02A2: f1 f7
    rjmp loc_02a6  ; 0x02A4: 00 c0

loc_02a6:
    nop  ; 0x02A6: 00 00
    rjmp loc_0270  ; 0x02A8: e3 cf

loc_02aa:
    cli  ; 0x02AA: f8 94

loc_02ac:
    rjmp loc_02ac  ; 0x02AC: ff cf
    .byte 0xff, 0x00  ; 0x02AE: raw data (.word)
