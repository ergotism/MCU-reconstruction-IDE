; ==========================================================================
; RECONSTRUCTED GNU ASSEMBLY DUMP (MCU RECONSTRUCTION IDE)
; Source: original_mcu_dump_uhdlikwb.hex
; Target: ATMEGA328P (avr5)
; ==========================================================================
.section .text,"ax",@progbits
.global __vectors
.global reset_handler

__vectors:

sub_0000:
    jmp reset_handler  ; 0x0000: 0c 94 5c 00  ; Vector 0x0000: RESET
    jmp ISR_INT0  ; 0x0004: 0c 94 6e 00  ; Vector 0x0004: INT0
    jmp ISR_INT0  ; 0x0008: 0c 94 6e 00  ; Vector 0x0008: INT1
    jmp ISR_INT0  ; 0x000C: 0c 94 6e 00  ; Vector 0x000C: PCINT0
    jmp ISR_INT0  ; 0x0010: 0c 94 6e 00  ; Vector 0x0010: PCINT1
    jmp ISR_INT0  ; 0x0014: 0c 94 6e 00  ; Vector 0x0014: PCINT2
    jmp ISR_INT0  ; 0x0018: 0c 94 6e 00  ; Vector 0x0018: WDT
    jmp ISR_INT0  ; 0x001C: 0c 94 6e 00  ; Vector 0x001C: TIMER2_COMPA
    jmp ISR_INT0  ; 0x0020: 0c 94 6e 00  ; Vector 0x0020: TIMER2_COMPB
    jmp ISR_INT0  ; 0x0024: 0c 94 6e 00  ; Vector 0x0024: TIMER2_OVF
    jmp ISR_INT0  ; 0x0028: 0c 94 6e 00  ; Vector 0x0028: TIMER1_CAPT
    jmp ISR_INT0  ; 0x002C: 0c 94 6e 00  ; Vector 0x002C: TIMER1_COMPA
    jmp ISR_INT0  ; 0x0030: 0c 94 6e 00  ; Vector 0x0030: TIMER1_COMPB
    jmp ISR_INT0  ; 0x0034: 0c 94 6e 00  ; Vector 0x0034: TIMER1_OVF
    jmp ISR_INT0  ; 0x0038: 0c 94 6e 00  ; Vector 0x0038: TIMER0_COMPA
    jmp ISR_INT0  ; 0x003C: 0c 94 6e 00  ; Vector 0x003C: TIMER0_COMPB
    jmp ISR_TIMER0_OVF  ; 0x0040: 0c 94 13 01  ; Vector 0x0040: TIMER0_OVF
    jmp ISR_INT0  ; 0x0044: 0c 94 6e 00  ; Vector 0x0044: SPI_STC
    jmp ISR_INT0  ; 0x0048: 0c 94 6e 00  ; Vector 0x0048: USART_RX
    jmp ISR_INT0  ; 0x004C: 0c 94 6e 00  ; Vector 0x004C: USART_UDRE
    jmp ISR_INT0  ; 0x0050: 0c 94 6e 00  ; Vector 0x0050: USART_TX
    jmp ISR_INT0  ; 0x0054: 0c 94 6e 00  ; Vector 0x0054: ADC
    jmp ISR_INT0  ; 0x0058: 0c 94 6e 00  ; Vector 0x0058: EE_READY
    jmp ISR_INT0  ; 0x005C: 0c 94 6e 00  ; Vector 0x005C: ANALOG_COMP
    jmp ISR_INT0  ; 0x0060: 0c 94 6e 00  ; Vector 0x0060: TWI
    jmp ISR_INT0  ; 0x0064: 0c 94 6e 00  ; Vector 0x0064: SPM_READY
    nop  ; 0x0068: 00 00
    nop  ; 0x006A: 00 00
    .byte 0x24, 0x00  ; 0x006C: raw data (.word)
    .byte 0x27, 0x00  ; 0x006E: raw data (.word)
    .byte 0x2a, 0x00  ; 0x0070: raw data (.word)
    nop  ; 0x0072: 00 00
    nop  ; 0x0074: 00 00
    .byte 0x25, 0x00  ; 0x0076: raw data (.word)
    .byte 0x28, 0x00  ; 0x0078: raw data (.word)
    .byte 0x2b, 0x00  ; 0x007A: raw data (.word)
    cpc r0, r4  ; 0x007C: 04 04
    cpc r0, r4  ; 0x007E: 04 04
    cpc r0, r4  ; 0x0080: 04 04
    cpc r0, r4  ; 0x0082: 04 04
    muls r16, r18  ; 0x0084: 02 02
    muls r16, r18  ; 0x0086: 02 02
    muls r16, r18  ; 0x0088: 02 02
    mulsu r16, r19  ; 0x008A: 03 03
    mulsu r16, r19  ; 0x008C: 03 03
    mulsu r16, r19  ; 0x008E: 03 03
    muls r16, r17  ; 0x0090: 01 02
    sbc r0, r4  ; 0x0092: 04 08
    and r1, r0  ; 0x0094: 10 20
    ld r4, Z  ; 0x0096: 40 80
    muls r16, r17  ; 0x0098: 01 02
    sbc r0, r4  ; 0x009A: 04 08
    and r1, r0  ; 0x009C: 10 20
    muls r16, r17  ; 0x009E: 01 02
    sbc r0, r4  ; 0x00A0: 04 08
    and r1, r0  ; 0x00A2: 10 20
    nop  ; 0x00A4: 00 00
    sbc r0, r0  ; 0x00A6: 00 08
    muls r16, r16  ; 0x00A8: 00 02
    .byte 0x01, 0x00  ; 0x00AA: raw data (.word)
    mulsu r16, r16  ; 0x00AC: 00 03
    cpc r16, r20  ; 0x00AE: 04 07
    nop  ; 0x00B0: 00 00
    nop  ; 0x00B2: 00 00
    nop  ; 0x00B4: 00 00
    nop  ; 0x00B6: 00 00

reset_handler:
    eor r1, r1  ; 0x00B8: 11 24
    out 0x3f, r1  ; 0x00BA: 1f be
    ldi r28, 0xFF  ; 0x00BC: cf ef
    ldi r29, 0x08  ; 0x00BE: d8 e0
    out 0x3e, r29  ; 0x00C0: de bf
    out 0x3d, r28  ; 0x00C2: cd bf
    ldi r18, 0x01  ; 0x00C4: 21 e0
    ldi r26, 0x00  ; 0x00C6: a0 e0
    ldi r27, 0x01  ; 0x00C8: b1 e0
    rjmp loc_00ce  ; 0x00CA: 01 c0

loc_00cc:
    st X+, r1  ; 0x00CC: 1d 92

loc_00ce:
    cpi r26, 0x09  ; 0x00CE: a9 30
    cpc r27, r18  ; 0x00D0: b2 07
    brne loc_00cc  ; 0x00D2: e1 f7
    call sub_02ba  ; 0x00D4: 0e 94 5d 01
    jmp loc_0398  ; 0x00D8: 0c 94 cc 01

ISR_INT0:
    jmp sub_0000  ; 0x00DC: 0c 94 00 00

sub_00e0:
    ldi r30, 0xB1  ; 0x00E0: e1 eb
    ldi r31, 0x00  ; 0x00E2: f0 e0
    lpm r18, Z  ; 0x00E4: 24 91
    ldi r30, 0x9D  ; 0x00E6: ed e9
    ldi r31, 0x00  ; 0x00E8: f0 e0
    lpm r25, Z  ; 0x00EA: 94 91
    ldi r30, 0x89  ; 0x00EC: e9 e8
    ldi r31, 0x00  ; 0x00EE: f0 e0
    lpm r30, Z  ; 0x00F0: e4 91
    and r30, r30  ; 0x00F2: ee 23
    breq loc_0128  ; 0x00F4: c9 f0
    and r18, r18  ; 0x00F6: 22 23
    breq loc_0108  ; 0x00F8: 39 f0
    cpi r18, 0x03  ; 0x00FA: 23 30
    breq loc_013e  ; 0x00FC: 01 f1
    brcc loc_012a  ; 0x00FE: a8 f4
    cpi r18, 0x01  ; 0x0100: 21 30
    breq loc_014a  ; 0x0102: 19 f1
    cpi r18, 0x02  ; 0x0104: 22 30
    breq loc_0152  ; 0x0106: 29 f1

loc_0108:
    ldi r31, 0x00  ; 0x0108: f0 e0
    add r30, r30  ; 0x010A: ee 0f
    adc r31, r31  ; 0x010C: ff 1f
    subi r30, 0x8E  ; 0x010E: ee 58
    sbci r31, 0xFF  ; 0x0110: ff 4f
    lpm r26, Z+  ; 0x0112: a5 91
    lpm r27, Z  ; 0x0114: b4 91
    in r18, 0x3f  ; 0x0116: 2f b7
    cli  ; 0x0118: f8 94
    ld r30, X  ; 0x011A: ec 91
    cpse r24, r1  ; 0x011C: 81 11
    rjmp loc_016c  ; 0x011E: 26 c0
    com r25  ; 0x0120: 90 95
    and r25, r30  ; 0x0122: 9e 23

loc_0124:
    st X, r25  ; 0x0124: 9c 93
    out 0x3f, r18  ; 0x0126: 2f bf

loc_0128:
    ret  ; 0x0128: 08 95

loc_012a:
    cpi r18, 0x07  ; 0x012A: 27 30
    breq loc_0158  ; 0x012C: a9 f0
    cpi r18, 0x08  ; 0x012E: 28 30
    breq loc_0164  ; 0x0130: c9 f0
    cpi r18, 0x04  ; 0x0132: 24 30
    brne loc_0108  ; 0x0134: 49 f7
    lds r18, 0x0080  ; 0x0136: 20 91 80 00
    andi r18, 0xDF  ; 0x013A: 2f 7d
    rjmp loc_0144  ; 0x013C: 03 c0

loc_013e:
    lds r18, 0x0080  ; 0x013E: 20 91 80 00
    andi r18, 0x7F  ; 0x0142: 2f 77

loc_0144:
    sts 0x0080, r18  ; 0x0144: 20 93 80 00
    rjmp loc_0108  ; 0x0148: df cf

loc_014a:
    in r18, 0x24  ; 0x014A: 24 b5
    andi r18, 0x7F  ; 0x014C: 2f 77

loc_014e:
    out 0x24, r18  ; 0x014E: 24 bd
    rjmp loc_0108  ; 0x0150: db cf

loc_0152:
    in r18, 0x24  ; 0x0152: 24 b5
    andi r18, 0xDF  ; 0x0154: 2f 7d
    rjmp loc_014e  ; 0x0156: fb cf

loc_0158:
    lds r18, 0x00B0  ; 0x0158: 20 91 b0 00
    andi r18, 0x7F  ; 0x015C: 2f 77

loc_015e:
    sts 0x00B0, r18  ; 0x015E: 20 93 b0 00
    rjmp loc_0108  ; 0x0162: d2 cf

loc_0164:
    lds r18, 0x00B0  ; 0x0164: 20 91 b0 00
    andi r18, 0xDF  ; 0x0168: 2f 7d
    rjmp loc_015e  ; 0x016A: f9 cf

loc_016c:
    or r25, r30  ; 0x016C: 9e 2b
    rjmp loc_0124  ; 0x016E: da cf

sub_0170:
    in r19, 0x3f  ; 0x0170: 3f b7
    cli  ; 0x0172: f8 94
    lds r24, 0x0105  ; 0x0174: 80 91 05 01
    lds r25, 0x0106  ; 0x0178: 90 91 06 01
    lds r26, 0x0107  ; 0x017C: a0 91 07 01
    lds r27, 0x0108  ; 0x0180: b0 91 08 01
    in r18, 0x26  ; 0x0184: 26 b5
    sbis 0x15, 0  ; 0x0186: a8 9b
    rjmp loc_0194  ; 0x0188: 05 c0
    cpi r18, 0xFF  ; 0x018A: 2f 3f
    breq loc_0194  ; 0x018C: 19 f0
    adiw r24, 0x01  ; 0x018E: 01 96
    adc r26, r1  ; 0x0190: a1 1d
    adc r27, r1  ; 0x0192: b1 1d

loc_0194:
    out 0x3f, r19  ; 0x0194: 3f bf
    mov r27, r26  ; 0x0196: ba 2f
    mov r26, r25  ; 0x0198: a9 2f
    mov r25, r24  ; 0x019A: 98 2f
    eor r24, r24  ; 0x019C: 88 27
    movw r22, r24  ; 0x019E: bc 01
    movw r24, r26  ; 0x01A0: cd 01
    add r22, r18  ; 0x01A2: 62 0f
    adc r23, r1  ; 0x01A4: 71 1d
    adc r24, r1  ; 0x01A6: 81 1d
    adc r25, r1  ; 0x01A8: 91 1d
    ldi r20, 0x02  ; 0x01AA: 42 e0

loc_01ac:
    add r22, r22  ; 0x01AC: 66 0f
    adc r23, r23  ; 0x01AE: 77 1f
    adc r24, r24  ; 0x01B0: 88 1f
    adc r25, r25  ; 0x01B2: 99 1f
    dec r20  ; 0x01B4: 4a 95
    brne loc_01ac  ; 0x01B6: d1 f7
    ret  ; 0x01B8: 08 95

sub_01ba:
    push r8  ; 0x01BA: 8f 92
    push r9  ; 0x01BC: 9f 92
    push r10  ; 0x01BE: af 92
    push r11  ; 0x01C0: bf 92
    push r12  ; 0x01C2: cf 92
    push r13  ; 0x01C4: df 92
    push r14  ; 0x01C6: ef 92
    push r15  ; 0x01C8: ff 92
    call sub_0170  ; 0x01CA: 0e 94 b8 00
    movw r8, r22  ; 0x01CE: 4b 01
    movw r10, r24  ; 0x01D0: 5c 01
    ldi r24, 0xE8  ; 0x01D2: 88 ee
    mov r12, r24  ; 0x01D4: c8 2e
    ldi r24, 0x03  ; 0x01D6: 83 e0
    mov r13, r24  ; 0x01D8: d8 2e
    mov r14, r1  ; 0x01DA: e1 2c
    mov r15, r1  ; 0x01DC: f1 2c

loc_01de:
    call sub_0170  ; 0x01DE: 0e 94 b8 00
    sub r22, r8  ; 0x01E2: 68 19
    sbc r23, r9  ; 0x01E4: 79 09
    sbc r24, r10  ; 0x01E6: 8a 09
    sbc r25, r11  ; 0x01E8: 9b 09
    cpi r22, 0xE8  ; 0x01EA: 68 3e
    sbci r23, 0x03  ; 0x01EC: 73 40
    cpc r24, r1  ; 0x01EE: 81 05
    cpc r25, r1  ; 0x01F0: 91 05
    brcs loc_01de  ; 0x01F2: a8 f3
    ldi r18, 0x01  ; 0x01F4: 21 e0
    sub r12, r18  ; 0x01F6: c2 1a
    sbc r13, r1  ; 0x01F8: d1 08
    sbc r14, r1  ; 0x01FA: e1 08
    sbc r15, r1  ; 0x01FC: f1 08
    ldi r24, 0xE8  ; 0x01FE: 88 ee
    add r8, r24  ; 0x0200: 88 0e
    ldi r24, 0x03  ; 0x0202: 83 e0
    adc r9, r24  ; 0x0204: 98 1e
    adc r10, r1  ; 0x0206: a1 1c
    adc r11, r1  ; 0x0208: b1 1c
    cp r12, r1  ; 0x020A: c1 14
    cpc r13, r1  ; 0x020C: d1 04
    cpc r14, r1  ; 0x020E: e1 04
    cpc r15, r1  ; 0x0210: f1 04
    brne loc_01de  ; 0x0212: 29 f7
    pop r15  ; 0x0214: ff 90
    pop r14  ; 0x0216: ef 90
    pop r13  ; 0x0218: df 90
    pop r12  ; 0x021A: cf 90
    pop r11  ; 0x021C: bf 90
    pop r10  ; 0x021E: af 90
    pop r9  ; 0x0220: 9f 90
    pop r8  ; 0x0222: 8f 90
    ret  ; 0x0224: 08 95

ISR_TIMER0_OVF:
    push r1  ; 0x0226: 1f 92
    push r0  ; 0x0228: 0f 92
    in r0, 0x3f  ; 0x022A: 0f b6
    push r0  ; 0x022C: 0f 92
    eor r1, r1  ; 0x022E: 11 24
    push r18  ; 0x0230: 2f 93
    push r19  ; 0x0232: 3f 93
    push r24  ; 0x0234: 8f 93
    push r25  ; 0x0236: 9f 93
    push r26  ; 0x0238: af 93
    push r27  ; 0x023A: bf 93
    lds r24, 0x0101  ; 0x023C: 80 91 01 01
    lds r25, 0x0102  ; 0x0240: 90 91 02 01
    lds r26, 0x0103  ; 0x0244: a0 91 03 01
    lds r27, 0x0104  ; 0x0248: b0 91 04 01
    lds r19, 0x0100  ; 0x024C: 30 91 00 01
    ldi r18, 0x03  ; 0x0250: 23 e0
    add r18, r19  ; 0x0252: 23 0f
    cpi r18, 0x7D  ; 0x0254: 2d 37
    brcc loc_02ae  ; 0x0256: 58 f5
    adiw r24, 0x01  ; 0x0258: 01 96
    adc r26, r1  ; 0x025A: a1 1d
    adc r27, r1  ; 0x025C: b1 1d

loc_025e:
    sts 0x0100, r18  ; 0x025E: 20 93 00 01
    sts 0x0101, r24  ; 0x0262: 80 93 01 01
    sts 0x0102, r25  ; 0x0266: 90 93 02 01
    sts 0x0103, r26  ; 0x026A: a0 93 03 01
    sts 0x0104, r27  ; 0x026E: b0 93 04 01
    lds r24, 0x0105  ; 0x0272: 80 91 05 01
    lds r25, 0x0106  ; 0x0276: 90 91 06 01
    lds r26, 0x0107  ; 0x027A: a0 91 07 01
    lds r27, 0x0108  ; 0x027E: b0 91 08 01
    adiw r24, 0x01  ; 0x0282: 01 96
    adc r26, r1  ; 0x0284: a1 1d
    adc r27, r1  ; 0x0286: b1 1d
    sts 0x0105, r24  ; 0x0288: 80 93 05 01
    sts 0x0106, r25  ; 0x028C: 90 93 06 01
    sts 0x0107, r26  ; 0x0290: a0 93 07 01
    sts 0x0108, r27  ; 0x0294: b0 93 08 01
    pop r27  ; 0x0298: bf 91
    pop r26  ; 0x029A: af 91
    pop r25  ; 0x029C: 9f 91
    pop r24  ; 0x029E: 8f 91
    pop r19  ; 0x02A0: 3f 91
    pop r18  ; 0x02A2: 2f 91
    pop r0  ; 0x02A4: 0f 90
    out 0x3f, r0  ; 0x02A6: 0f be
    pop r0  ; 0x02A8: 0f 90
    pop r1  ; 0x02AA: 1f 90
    reti  ; 0x02AC: 18 95

loc_02ae:
    ldi r18, 0x86  ; 0x02AE: 26 e8
    add r18, r19  ; 0x02B0: 23 0f
    adiw r24, 0x02  ; 0x02B2: 02 96
    adc r26, r1  ; 0x02B4: a1 1d
    adc r27, r1  ; 0x02B6: b1 1d
    rjmp loc_025e  ; 0x02B8: d2 cf

sub_02ba:
    sei  ; 0x02BA: 78 94
    in r24, 0x24  ; 0x02BC: 84 b5
    ori r24, 0x02  ; 0x02BE: 82 60
    out 0x24, r24  ; 0x02C0: 84 bd
    in r24, 0x24  ; 0x02C2: 84 b5
    ori r24, 0x01  ; 0x02C4: 81 60
    out 0x24, r24  ; 0x02C6: 84 bd
    in r24, 0x25  ; 0x02C8: 85 b5
    ori r24, 0x02  ; 0x02CA: 82 60
    out 0x25, r24  ; 0x02CC: 85 bd
    in r24, 0x25  ; 0x02CE: 85 b5
    ori r24, 0x01  ; 0x02D0: 81 60
    out 0x25, r24  ; 0x02D2: 85 bd
    lds r24, 0x006E  ; 0x02D4: 80 91 6e 00
    ori r24, 0x01  ; 0x02D8: 81 60
    sts 0x006E, r24  ; 0x02DA: 80 93 6e 00
    sts 0x0081, r1  ; 0x02DE: 10 92 81 00
    lds r24, 0x0081  ; 0x02E2: 80 91 81 00
    ori r24, 0x02  ; 0x02E6: 82 60
    sts 0x0081, r24  ; 0x02E8: 80 93 81 00
    lds r24, 0x0081  ; 0x02EC: 80 91 81 00
    ori r24, 0x01  ; 0x02F0: 81 60
    sts 0x0081, r24  ; 0x02F2: 80 93 81 00
    lds r24, 0x0080  ; 0x02F6: 80 91 80 00
    ori r24, 0x01  ; 0x02FA: 81 60
    sts 0x0080, r24  ; 0x02FC: 80 93 80 00
    lds r24, 0x00B1  ; 0x0300: 80 91 b1 00
    ori r24, 0x04  ; 0x0304: 84 60
    sts 0x00B1, r24  ; 0x0306: 80 93 b1 00
    lds r24, 0x00B0  ; 0x030A: 80 91 b0 00
    ori r24, 0x01  ; 0x030E: 81 60
    sts 0x00B0, r24  ; 0x0310: 80 93 b0 00
    lds r24, 0x007A  ; 0x0314: 80 91 7a 00
    ori r24, 0x04  ; 0x0318: 84 60
    sts 0x007A, r24  ; 0x031A: 80 93 7a 00
    lds r24, 0x007A  ; 0x031E: 80 91 7a 00
    ori r24, 0x02  ; 0x0322: 82 60
    sts 0x007A, r24  ; 0x0324: 80 93 7a 00
    lds r24, 0x007A  ; 0x0328: 80 91 7a 00
    ori r24, 0x01  ; 0x032C: 81 60
    sts 0x007A, r24  ; 0x032E: 80 93 7a 00
    lds r24, 0x007A  ; 0x0332: 80 91 7a 00
    ori r24, 0x80  ; 0x0336: 80 68
    sts 0x007A, r24  ; 0x0338: 80 93 7a 00
    sts 0x00C1, r1  ; 0x033C: 10 92 c1 00
    ldi r30, 0x9D  ; 0x0340: ed e9
    ldi r31, 0x00  ; 0x0342: f0 e0
    lpm r18, Z  ; 0x0344: 24 91
    ldi r30, 0x89  ; 0x0346: e9 e8
    ldi r31, 0x00  ; 0x0348: f0 e0
    lpm r24, Z  ; 0x034A: 84 91
    and r24, r24  ; 0x034C: 88 23
    breq loc_0376  ; 0x034E: 99 f0
    ldi r25, 0x00  ; 0x0350: 90 e0
    add r24, r24  ; 0x0352: 88 0f
    adc r25, r25  ; 0x0354: 99 1f
    movw r30, r24  ; 0x0356: fc 01
    subi r30, 0x98  ; 0x0358: e8 59
    sbci r31, 0xFF  ; 0x035A: ff 4f
    lpm r26, Z+  ; 0x035C: a5 91
    lpm r27, Z  ; 0x035E: b4 91

sub_0360:
    movw r30, r24  ; 0x0360: fc 01
    subi r30, 0x8E  ; 0x0362: ee 58
    sbci r31, 0xFF  ; 0x0364: ff 4f
    lpm r24, Z+  ; 0x0366: 85 91
    lpm r25, Z  ; 0x0368: 94 91
    in r24, 0x3f  ; 0x036A: 8f b7
    cli  ; 0x036C: f8 94
    ld r30, X  ; 0x036E: ec 91
    or r30, r18  ; 0x0370: e2 2b
    st X, r30  ; 0x0372: ec 93
    out 0x3f, r24  ; 0x0374: 8f bf

loc_0376:
    ldi r28, 0x00  ; 0x0376: c0 e0
    ldi r29, 0x00  ; 0x0378: d0 e0

loc_037a:
    ldi r24, 0x01  ; 0x037A: 81 e0
    call sub_00e0  ; 0x037C: 0e 94 70 00
    call sub_01ba  ; 0x0380: 0e 94 dd 00
    ldi r24, 0x00  ; 0x0384: 80 e0
    call sub_00e0  ; 0x0386: 0e 94 70 00
    call sub_01ba  ; 0x038A: 0e 94 dd 00
    sbiw r28, 0x00  ; 0x038E: 20 97

loc_0390:
    breq loc_037a  ; 0x0390: a1 f3
    call sub_0000  ; 0x0392: 0e 94 00 00
    rjmp loc_037a  ; 0x0396: f1 cf

loc_0398:
    cli  ; 0x0398: f8 94

loc_039a:
    rjmp loc_039a  ; 0x039A: ff cf
