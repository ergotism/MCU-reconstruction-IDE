; ==========================================================================
; RECONSTRUCTED GNU ASSEMBLY DUMP (MCU RECONSTRUCTION IDE)
; Source: avr-gcc 7.3.0 -Os build of pin_mega_ram.c (atmega2560, 16 MHz)
; Target: ATMEGA2560 (avr6)
; ==========================================================================
; @section .seg_0 0x0000
; @section .seg_1 0x1000
; @section .seg_2 0x1040
.section .seg_0,"ax",@progbits
.global __vectors
.global reset_handler

__vectors:

__vectors_start:
    jmp reset_handler  ; 0x0000: 0c 94 77 01  ; Vector 0x0000: RESET
    jmp ISR_INT0  ; 0x0004: 0c 94 98 01  ; Vector 0x0004: INT0
    jmp ISR_INT0  ; 0x0008: 0c 94 98 01  ; Vector 0x0008: INT1
    jmp ISR_INT0  ; 0x000C: 0c 94 98 01  ; Vector 0x000C: INT2
    jmp ISR_INT0  ; 0x0010: 0c 94 98 01  ; Vector 0x0010: INT3
    jmp ISR_INT0  ; 0x0014: 0c 94 98 01  ; Vector 0x0014: INT4
    jmp ISR_INT0  ; 0x0018: 0c 94 98 01  ; Vector 0x0018: INT5
    jmp ISR_INT0  ; 0x001C: 0c 94 98 01  ; Vector 0x001C: INT6
    jmp ISR_INT0  ; 0x0020: 0c 94 98 01  ; Vector 0x0020: INT7
    jmp ISR_INT0  ; 0x0024: 0c 94 98 01  ; Vector 0x0024: PCINT0
    jmp ISR_INT0  ; 0x0028: 0c 94 98 01  ; Vector 0x0028: PCINT1
    jmp ISR_INT0  ; 0x002C: 0c 94 98 01  ; Vector 0x002C: PCINT2
    jmp ISR_INT0  ; 0x0030: 0c 94 98 01  ; Vector 0x0030: WDT
    jmp ISR_TIMER2_COMPA  ; 0x0034: 0c 94 e9 01  ; Vector 0x0034: TIMER2_COMPA
    jmp ISR_INT0  ; 0x0038: 0c 94 98 01  ; Vector 0x0038: TIMER2_COMPB
    jmp ISR_INT0  ; 0x003C: 0c 94 98 01  ; Vector 0x003C: TIMER2_OVF
    jmp ISR_INT0  ; 0x0040: 0c 94 98 01  ; Vector 0x0040: TIMER1_CAPT
    jmp ISR_TIMER1_COMPA  ; 0x0044: 0c 94 b8 01  ; Vector 0x0044: TIMER1_COMPA
    jmp ISR_INT0  ; 0x0048: 0c 94 98 01  ; Vector 0x0048: TIMER1_COMPB
    jmp ISR_INT0  ; 0x004C: 0c 94 98 01  ; Vector 0x004C: TIMER1_COMPC
    jmp ISR_INT0  ; 0x0050: 0c 94 98 01  ; Vector 0x0050: TIMER1_OVF
    jmp ISR_INT0  ; 0x0054: 0c 94 98 01  ; Vector 0x0054: TIMER0_COMPA
    jmp ISR_INT0  ; 0x0058: 0c 94 98 01  ; Vector 0x0058: TIMER0_COMPB
    jmp ISR_INT0  ; 0x005C: 0c 94 98 01  ; Vector 0x005C: TIMER0_OVF
    jmp ISR_INT0  ; 0x0060: 0c 94 98 01  ; Vector 0x0060: SPI_STC
    jmp ISR_INT0  ; 0x0064: 0c 94 98 01  ; Vector 0x0064: USART0_RX
    jmp ISR_INT0  ; 0x0068: 0c 94 98 01  ; Vector 0x0068: USART0_UDRE
    jmp ISR_INT0  ; 0x006C: 0c 94 98 01  ; Vector 0x006C: USART0_TX
    jmp ISR_INT0  ; 0x0070: 0c 94 98 01  ; Vector 0x0070: ANALOG_COMP
    jmp ISR_ADC  ; 0x0074: 0c 94 13 02  ; Vector 0x0074: ADC
    jmp ISR_INT0  ; 0x0078: 0c 94 98 01  ; Vector 0x0078: EE_READY
    jmp ISR_INT0  ; 0x007C: 0c 94 98 01  ; Vector 0x007C: TIMER3_CAPT
    jmp ISR_INT0  ; 0x0080: 0c 94 98 01  ; Vector 0x0080: TIMER3_COMPA
    jmp ISR_INT0  ; 0x0084: 0c 94 98 01  ; Vector 0x0084: TIMER3_COMPB
    jmp ISR_INT0  ; 0x0088: 0c 94 98 01  ; Vector 0x0088: TIMER3_COMPC
    jmp ISR_INT0  ; 0x008C: 0c 94 98 01  ; Vector 0x008C: TIMER3_OVF
    jmp ISR_INT0  ; 0x0090: 0c 94 98 01  ; Vector 0x0090: USART1_RX
    jmp ISR_INT0  ; 0x0094: 0c 94 98 01  ; Vector 0x0094: USART1_UDRE
    jmp ISR_INT0  ; 0x0098: 0c 94 98 01  ; Vector 0x0098: USART1_TX
    jmp ISR_INT0  ; 0x009C: 0c 94 98 01  ; Vector 0x009C: TWI
    jmp ISR_INT0  ; 0x00A0: 0c 94 98 01  ; Vector 0x00A0: SPM_READY
    jmp ISR_INT0  ; 0x00A4: 0c 94 98 01  ; Vector 0x00A4: TIMER4_CAPT
    jmp ISR_INT0  ; 0x00A8: 0c 94 98 01  ; Vector 0x00A8: TIMER4_COMPA
    jmp ISR_INT0  ; 0x00AC: 0c 94 98 01  ; Vector 0x00AC: TIMER4_COMPB
    jmp ISR_INT0  ; 0x00B0: 0c 94 98 01  ; Vector 0x00B0: TIMER4_COMPC
    jmp ISR_INT0  ; 0x00B4: 0c 94 98 01  ; Vector 0x00B4: TIMER4_OVF
    jmp ISR_INT0  ; 0x00B8: 0c 94 98 01  ; Vector 0x00B8: TIMER5_CAPT
    jmp ISR_INT0  ; 0x00BC: 0c 94 98 01  ; Vector 0x00BC: TIMER5_COMPA
    jmp ISR_INT0  ; 0x00C0: 0c 94 98 01  ; Vector 0x00C0: TIMER5_COMPB
    jmp ISR_INT0  ; 0x00C4: 0c 94 98 01  ; Vector 0x00C4: TIMER5_COMPC
    jmp ISR_INT0  ; 0x00C8: 0c 94 98 01  ; Vector 0x00C8: TIMER5_OVF
    jmp ISR_INT0  ; 0x00CC: 0c 94 98 01  ; Vector 0x00CC: USART2_RX
    jmp ISR_INT0  ; 0x00D0: 0c 94 98 01  ; Vector 0x00D0: USART2_UDRE
    jmp ISR_INT0  ; 0x00D4: 0c 94 98 01  ; Vector 0x00D4: USART2_TX
    jmp ISR_INT0  ; 0x00D8: 0c 94 98 01  ; Vector 0x00D8: USART3_RX
    jmp ISR_INT0  ; 0x00DC: 0c 94 98 01  ; Vector 0x00DC: USART3_UDRE
    jmp ISR_INT0  ; 0x00E0: 0c 94 98 01  ; Vector 0x00E0: USART3_TX
    jmp loc_1040  ; 0x00E4: 0c 94 20 08
    nop  ; 0x00E8: 00 00
    movw r0, r4  ; 0x00EA: 02 01
    .byte 0x2e, 0x00  ; 0x00EC: raw data (.word)
    nop  ; 0x00EE: 00 00
    nop  ; 0x00F0: 00 00
    nop  ; 0x00F2: 00 00
    nop  ; 0x00F4: 00 00
    sbci r16, 0x00  ; 0x00F6: 00 40
    nop  ; 0x00F8: 00 00
    nop  ; 0x00FA: 00 00
    nop  ; 0x00FC: 00 00
    nop  ; 0x00FE: 00 00
    nop  ; 0x0100: 00 00
    nop  ; 0x0102: 00 00
    nop  ; 0x0104: 00 00
    nop  ; 0x0106: 00 00
    nop  ; 0x0108: 00 00
    nop  ; 0x010A: 00 00
    nop  ; 0x010C: 00 00
    nop  ; 0x010E: 00 00
    nop  ; 0x0110: 00 00
    nop  ; 0x0112: 00 00
    nop  ; 0x0114: 00 00
    nop  ; 0x0116: 00 00
    nop  ; 0x0118: 00 00
    nop  ; 0x011A: 00 00
    nop  ; 0x011C: 00 00
    nop  ; 0x011E: 00 00
    nop  ; 0x0120: 00 00
    nop  ; 0x0122: 00 00
    nop  ; 0x0124: 00 00
    nop  ; 0x0126: 00 00
    nop  ; 0x0128: 00 00
    nop  ; 0x012A: 00 00
    nop  ; 0x012C: 00 00
    nop  ; 0x012E: 00 00
    nop  ; 0x0130: 00 00
    nop  ; 0x0132: 00 00
    nop  ; 0x0134: 00 00
    nop  ; 0x0136: 00 00
    nop  ; 0x0138: 00 00
    nop  ; 0x013A: 00 00
    nop  ; 0x013C: 00 00
    nop  ; 0x013E: 00 00
    nop  ; 0x0140: 00 00
    nop  ; 0x0142: 00 00
    nop  ; 0x0144: 00 00
    nop  ; 0x0146: 00 00
    nop  ; 0x0148: 00 00
    nop  ; 0x014A: 00 00
    nop  ; 0x014C: 00 00
    nop  ; 0x014E: 00 00
    nop  ; 0x0150: 00 00
    nop  ; 0x0152: 00 00
    nop  ; 0x0154: 00 00
    nop  ; 0x0156: 00 00
    nop  ; 0x0158: 00 00
    nop  ; 0x015A: 00 00
    nop  ; 0x015C: 00 00
    nop  ; 0x015E: 00 00
    nop  ; 0x0160: 00 00
    nop  ; 0x0162: 00 00
    nop  ; 0x0164: 00 00
    nop  ; 0x0166: 00 00
    nop  ; 0x0168: 00 00
    nop  ; 0x016A: 00 00
    nop  ; 0x016C: 00 00
    nop  ; 0x016E: 00 00
    nop  ; 0x0170: 00 00
    nop  ; 0x0172: 00 00
    nop  ; 0x0174: 00 00
    nop  ; 0x0176: 00 00
    nop  ; 0x0178: 00 00
    nop  ; 0x017A: 00 00
    nop  ; 0x017C: 00 00
    nop  ; 0x017E: 00 00
    nop  ; 0x0180: 00 00
    nop  ; 0x0182: 00 00
    nop  ; 0x0184: 00 00
    nop  ; 0x0186: 00 00
    nop  ; 0x0188: 00 00
    nop  ; 0x018A: 00 00
    nop  ; 0x018C: 00 00
    nop  ; 0x018E: 00 00
    nop  ; 0x0190: 00 00
    nop  ; 0x0192: 00 00
    nop  ; 0x0194: 00 00
    nop  ; 0x0196: 00 00
    nop  ; 0x0198: 00 00
    nop  ; 0x019A: 00 00
    nop  ; 0x019C: 00 00
    nop  ; 0x019E: 00 00
    nop  ; 0x01A0: 00 00
    nop  ; 0x01A2: 00 00
    nop  ; 0x01A4: 00 00
    nop  ; 0x01A6: 00 00
    nop  ; 0x01A8: 00 00
    nop  ; 0x01AA: 00 00
    nop  ; 0x01AC: 00 00
    nop  ; 0x01AE: 00 00
    nop  ; 0x01B0: 00 00
    nop  ; 0x01B2: 00 00
    nop  ; 0x01B4: 00 00
    nop  ; 0x01B6: 00 00
    nop  ; 0x01B8: 00 00
    nop  ; 0x01BA: 00 00
    nop  ; 0x01BC: 00 00
    nop  ; 0x01BE: 00 00
    nop  ; 0x01C0: 00 00
    nop  ; 0x01C2: 00 00
    nop  ; 0x01C4: 00 00
    nop  ; 0x01C6: 00 00
    nop  ; 0x01C8: 00 00
    nop  ; 0x01CA: 00 00
    nop  ; 0x01CC: 00 00
    nop  ; 0x01CE: 00 00
    nop  ; 0x01D0: 00 00
    nop  ; 0x01D2: 00 00
    nop  ; 0x01D4: 00 00
    nop  ; 0x01D6: 00 00
    nop  ; 0x01D8: 00 00
    nop  ; 0x01DA: 00 00
    nop  ; 0x01DC: 00 00
    nop  ; 0x01DE: 00 00
    nop  ; 0x01E0: 00 00
    nop  ; 0x01E2: 00 00
    nop  ; 0x01E4: 00 00
    nop  ; 0x01E6: 00 00
    nop  ; 0x01E8: 00 00
    nop  ; 0x01EA: 00 00
    cpse r0, r0  ; 0x01EC: 00 10
    nop  ; 0x01EE: 00 00
    nop  ; 0x01F0: 00 00
    nop  ; 0x01F2: 00 00
    nop  ; 0x01F4: 00 00
    movw r0, r0  ; 0x01F6: 00 01
    nop  ; 0x01F8: 00 00
    nop  ; 0x01FA: 00 00
    nop  ; 0x01FC: 00 00
    nop  ; 0x01FE: 00 00
    nop  ; 0x0200: 00 00
    nop  ; 0x0202: 00 00
    nop  ; 0x0204: 00 00
    nop  ; 0x0206: 00 00
    nop  ; 0x0208: 00 00
    nop  ; 0x020A: 00 00
    nop  ; 0x020C: 00 00
    nop  ; 0x020E: 00 00
    nop  ; 0x0210: 00 00
    nop  ; 0x0212: 00 00
    nop  ; 0x0214: 00 00
    nop  ; 0x0216: 00 00
    nop  ; 0x0218: 00 00
    nop  ; 0x021A: 00 00
    nop  ; 0x021C: 00 00
    nop  ; 0x021E: 00 00
    nop  ; 0x0220: 00 00
    nop  ; 0x0222: 00 00
    nop  ; 0x0224: 00 00
    nop  ; 0x0226: 00 00
    nop  ; 0x0228: 00 00
    nop  ; 0x022A: 00 00
    nop  ; 0x022C: 00 00
    nop  ; 0x022E: 00 00
    nop  ; 0x0230: 00 00
    nop  ; 0x0232: 00 00
    nop  ; 0x0234: 00 00
    nop  ; 0x0236: 00 00
    nop  ; 0x0238: 00 00
    nop  ; 0x023A: 00 00
    nop  ; 0x023C: 00 00
    nop  ; 0x023E: 00 00
    nop  ; 0x0240: 00 00
    nop  ; 0x0242: 00 00
    nop  ; 0x0244: 00 00
    nop  ; 0x0246: 00 00
    nop  ; 0x0248: 00 00
    nop  ; 0x024A: 00 00
    nop  ; 0x024C: 00 00
    nop  ; 0x024E: 00 00
    nop  ; 0x0250: 00 00
    nop  ; 0x0252: 00 00
    nop  ; 0x0254: 00 00
    nop  ; 0x0256: 00 00
    nop  ; 0x0258: 00 00
    nop  ; 0x025A: 00 00
    nop  ; 0x025C: 00 00
    nop  ; 0x025E: 00 00
    nop  ; 0x0260: 00 00
    nop  ; 0x0262: 00 00
    nop  ; 0x0264: 00 00
    nop  ; 0x0266: 00 00
    nop  ; 0x0268: 00 00
    nop  ; 0x026A: 00 00
    nop  ; 0x026C: 00 00
    nop  ; 0x026E: 00 00
    nop  ; 0x0270: 00 00
    nop  ; 0x0272: 00 00
    nop  ; 0x0274: 00 00
    nop  ; 0x0276: 00 00
    nop  ; 0x0278: 00 00
    nop  ; 0x027A: 00 00
    nop  ; 0x027C: 00 00
    nop  ; 0x027E: 00 00
    nop  ; 0x0280: 00 00
    nop  ; 0x0282: 00 00
    nop  ; 0x0284: 00 00
    nop  ; 0x0286: 00 00
    nop  ; 0x0288: 00 00
    nop  ; 0x028A: 00 00
    nop  ; 0x028C: 00 00
    nop  ; 0x028E: 00 00
    nop  ; 0x0290: 00 00
    nop  ; 0x0292: 00 00
    nop  ; 0x0294: 00 00
    nop  ; 0x0296: 00 00
    nop  ; 0x0298: 00 00
    nop  ; 0x029A: 00 00
    nop  ; 0x029C: 00 00
    nop  ; 0x029E: 00 00
    nop  ; 0x02A0: 00 00
    nop  ; 0x02A2: 00 00
    nop  ; 0x02A4: 00 00
    nop  ; 0x02A6: 00 00
    nop  ; 0x02A8: 00 00
    nop  ; 0x02AA: 00 00
    nop  ; 0x02AC: 00 00
    nop  ; 0x02AE: 00 00
    nop  ; 0x02B0: 00 00
    nop  ; 0x02B2: 00 00
    nop  ; 0x02B4: 00 00
    nop  ; 0x02B6: 00 00
    nop  ; 0x02B8: 00 00
    nop  ; 0x02BA: 00 00
    nop  ; 0x02BC: 00 00
    nop  ; 0x02BE: 00 00
    nop  ; 0x02C0: 00 00
    nop  ; 0x02C2: 00 00
    nop  ; 0x02C4: 00 00
    nop  ; 0x02C6: 00 00
    nop  ; 0x02C8: 00 00
    nop  ; 0x02CA: 00 00
    nop  ; 0x02CC: 00 00
    nop  ; 0x02CE: 00 00
    nop  ; 0x02D0: 00 00
    nop  ; 0x02D2: 00 00
    nop  ; 0x02D4: 00 00
    nop  ; 0x02D6: 00 00
    nop  ; 0x02D8: 00 00
    nop  ; 0x02DA: 00 00
    nop  ; 0x02DC: 00 00
    nop  ; 0x02DE: 00 00
    nop  ; 0x02E0: 00 00
    nop  ; 0x02E2: 00 00
    nop  ; 0x02E4: 00 00
    nop  ; 0x02E6: 00 00
    nop  ; 0x02E8: 00 00
    nop  ; 0x02EA: 00 00
    muls r16, r16  ; 0x02EC: 00 02

reset_handler:
    eor r1, r1  ; 0x02EE: 11 24
    out 0x3f, r1  ; 0x02F0: 1f be
    ldi r28, 0xFF  ; 0x02F2: cf ef
    ldi r29, 0x21  ; 0x02F4: d1 e2
    out 0x3e, r29  ; 0x02F6: de bf
    out 0x3d, r28  ; 0x02F8: cd bf
    ldi r16, 0x00  ; 0x02FA: 00 e0
    out 0x3c, r16  ; 0x02FC: 0c bf
    ldi r18, 0x02  ; 0x02FE: 22 e0
    ldi r26, 0x02  ; 0x0300: a2 e0
    ldi r27, 0x02  ; 0x0302: b2 e0
    rjmp loc_0308  ; 0x0304: 01 c0

loc_0306:
    st X+, r1  ; 0x0306: 1d 92

loc_0308:
    cpi r26, 0x04  ; 0x0308: a4 30
    cpc r27, r18  ; 0x030A: b2 07
    brne loc_0306  ; 0x030C: e1 f7
    ldi r17, 0x02  ; 0x030E: 12 e0
    ldi r26, 0x00  ; 0x0310: a0 e0
    ldi r27, 0x02  ; 0x0312: b2 e0
    ldi r30, 0x76  ; 0x0314: e6 e7
    ldi r31, 0x04  ; 0x0316: f4 e0
    ldi r16, 0x00  ; 0x0318: 00 e0
    out 0x3b, r16  ; 0x031A: 0b bf
    rjmp loc_0322  ; 0x031C: 02 c0

loc_031e:
    elpm r0, Z+  ; 0x031E: 07 90
    st X+, r0  ; 0x0320: 0d 92

loc_0322:
    cpi r26, 0x02  ; 0x0322: a2 30
    cpc r27, r17  ; 0x0324: b1 07
    brne loc_031e  ; 0x0326: d9 f7
    call sub_0444  ; 0x0328: 0e 94 22 02
    jmp loc_0472  ; 0x032C: 0c 94 39 02

ISR_INT0:
    jmp __vectors_start  ; 0x0330: 0c 94 00 00

sub_0334:
    ldi r25, 0x00  ; 0x0334: 90 e0
    movw r30, r24  ; 0x0336: fc 01
    subi r30, 0x12  ; 0x0338: e2 51
    sbci r31, 0xFE  ; 0x033A: fe 4f
    lpm r30, Z  ; 0x033C: e4 91
    and r30, r30  ; 0x033E: ee 23
    breq loc_0360  ; 0x0340: 79 f0
    ldi r31, 0x00  ; 0x0342: f0 e0
    add r30, r30  ; 0x0344: ee 0f
    adc r31, r31  ; 0x0346: ff 1f
    subi r30, 0x18  ; 0x0348: e8 51
    sbci r31, 0xFF  ; 0x034A: ff 4f
    lpm r26, Z+  ; 0x034C: a5 91
    lpm r27, Z  ; 0x034E: b4 91
    subi r24, 0x12  ; 0x0350: 82 51
    sbci r25, 0xFF  ; 0x0352: 9f 4f
    movw r30, r24  ; 0x0354: fc 01
    lpm r24, Z  ; 0x0356: 84 91
    ld r30, X  ; 0x0358: ec 91
    com r24  ; 0x035A: 80 95
    and r24, r30  ; 0x035C: 8e 23
    st X, r24  ; 0x035E: 8c 93

loc_0360:
    ret  ; 0x0360: 08 95

sub_0362:
    ldi r24, 0x09  ; 0x0362: 89 e0
    sts 0x0201, r24  ; 0x0364: 80 93 01 02
    ret  ; 0x0368: 08 95

sub_036a:
    sts 0x0200, r1  ; 0x036A: 10 92 00 02
    ret  ; 0x036E: 08 95

ISR_TIMER1_COMPA:
    push r1  ; 0x0370: 1f 92
    push r0  ; 0x0372: 0f 92
    in r0, 0x3f  ; 0x0374: 0f b6
    push r0  ; 0x0376: 0f 92
    eor r1, r1  ; 0x0378: 11 24
    in r0, 0x3b  ; 0x037A: 0b b6
    push r0  ; 0x037C: 0f 92
    push r18  ; 0x037E: 2f 93
    push r19  ; 0x0380: 3f 93
    push r20  ; 0x0382: 4f 93
    push r21  ; 0x0384: 5f 93
    push r22  ; 0x0386: 6f 93
    push r23  ; 0x0388: 7f 93
    push r24  ; 0x038A: 8f 93
    push r25  ; 0x038C: 9f 93
    push r26  ; 0x038E: af 93
    push r27  ; 0x0390: bf 93
    push r30  ; 0x0392: ef 93
    push r31  ; 0x0394: ff 93
    lds r24, 0x0202  ; 0x0396: 80 91 02 02
    lds r25, 0x0203  ; 0x039A: 90 91 03 02
    or r24, r25  ; 0x039E: 89 2b
    breq loc_03ac  ; 0x03A0: 29 f0
    lds r30, 0x0202  ; 0x03A2: e0 91 02 02
    lds r31, 0x0203  ; 0x03A6: f0 91 03 02
    eicall  ; 0x03AA: 19 95

loc_03ac:
    pop r31  ; 0x03AC: ff 91
    pop r30  ; 0x03AE: ef 91
    pop r27  ; 0x03B0: bf 91
    pop r26  ; 0x03B2: af 91
    pop r25  ; 0x03B4: 9f 91
    pop r24  ; 0x03B6: 8f 91
    pop r23  ; 0x03B8: 7f 91
    pop r22  ; 0x03BA: 6f 91
    pop r21  ; 0x03BC: 5f 91
    pop r20  ; 0x03BE: 4f 91
    pop r19  ; 0x03C0: 3f 91
    pop r18  ; 0x03C2: 2f 91
    pop r0  ; 0x03C4: 0f 90
    out 0x3b, r0  ; 0x03C6: 0b be
    pop r0  ; 0x03C8: 0f 90
    out 0x3f, r0  ; 0x03CA: 0f be
    pop r0  ; 0x03CC: 0f 90
    pop r1  ; 0x03CE: 1f 90
    reti  ; 0x03D0: 18 95

ISR_TIMER2_COMPA:
    push r1  ; 0x03D2: 1f 92
    push r0  ; 0x03D4: 0f 92
    in r0, 0x3f  ; 0x03D6: 0f b6
    push r0  ; 0x03D8: 0f 92
    eor r1, r1  ; 0x03DA: 11 24
    in r0, 0x3b  ; 0x03DC: 0b b6
    push r0  ; 0x03DE: 0f 92
    push r18  ; 0x03E0: 2f 93
    push r19  ; 0x03E2: 3f 93
    push r20  ; 0x03E4: 4f 93
    push r21  ; 0x03E6: 5f 93
    push r22  ; 0x03E8: 6f 93
    push r23  ; 0x03EA: 7f 93
    push r24  ; 0x03EC: 8f 93
    push r25  ; 0x03EE: 9f 93
    push r26  ; 0x03F0: af 93
    push r27  ; 0x03F2: bf 93
    push r30  ; 0x03F4: ef 93
    push r31  ; 0x03F6: ff 93
    lds r24, 0x0201  ; 0x03F8: 80 91 01 02
    call sub_0334  ; 0x03FC: 0e 94 9a 01
    pop r31  ; 0x0400: ff 91
    pop r30  ; 0x0402: ef 91
    pop r27  ; 0x0404: bf 91
    pop r26  ; 0x0406: af 91
    pop r25  ; 0x0408: 9f 91
    pop r24  ; 0x040A: 8f 91
    pop r23  ; 0x040C: 7f 91
    pop r22  ; 0x040E: 6f 91
    pop r21  ; 0x0410: 5f 91
    pop r20  ; 0x0412: 4f 91
    pop r19  ; 0x0414: 3f 91
    pop r18  ; 0x0416: 2f 91
    pop r0  ; 0x0418: 0f 90
    out 0x3b, r0  ; 0x041A: 0b be
    pop r0  ; 0x041C: 0f 90
    out 0x3f, r0  ; 0x041E: 0f be
    pop r0  ; 0x0420: 0f 90
    pop r1  ; 0x0422: 1f 90
    reti  ; 0x0424: 18 95

ISR_ADC:
    push r1  ; 0x0426: 1f 92
    push r0  ; 0x0428: 0f 92
    in r0, 0x3f  ; 0x042A: 0f b6
    push r0  ; 0x042C: 0f 92
    eor r1, r1  ; 0x042E: 11 24
    push r24  ; 0x0430: 8f 93
    ldi r24, 0x43  ; 0x0432: 83 e4
    sts 0x007C, r24  ; 0x0434: 80 93 7c 00
    pop r24  ; 0x0438: 8f 91
    pop r0  ; 0x043A: 0f 90
    out 0x3f, r0  ; 0x043C: 0f be
    pop r0  ; 0x043E: 0f 90
    pop r1  ; 0x0440: 1f 90
    reti  ; 0x0442: 18 95

sub_0444:
    ldi r24, 0x20  ; 0x0444: 80 e2
    ldi r25, 0x08  ; 0x0446: 98 e0
    sts 0x0203, r25  ; 0x0448: 90 93 03 02
    sts 0x0202, r24  ; 0x044C: 80 93 02 02
    call sub_0362  ; 0x0450: 0e 94 b1 01
    call sub_036a  ; 0x0454: 0e 94 b5 01
    ldi r24, 0x02  ; 0x0458: 82 e0
    sts 0x006F, r24  ; 0x045A: 80 93 6f 00
    sts 0x0070, r24  ; 0x045E: 80 93 70 00
    ldi r24, 0x41  ; 0x0462: 81 e4
    sts 0x007C, r24  ; 0x0464: 80 93 7c 00
    ldi r24, 0xEF  ; 0x0468: 8f ee
    sts 0x007A, r24  ; 0x046A: 80 93 7a 00
    sei  ; 0x046E: 78 94

loc_0470:
    rjmp loc_0470  ; 0x0470: ff cf

loc_0472:
    cli  ; 0x0472: f8 94

loc_0474:
    rjmp loc_0474  ; 0x0474: ff cf
    sbrs r16, 1  ; 0x0476: 01 ff

.section .seg_1,"ax",@progbits
    sbi 0x05, 0  ; 0x1000: 28 9a
    ret  ; 0x1002: 08 95

.section .seg_2,"ax",@progbits

loc_1040:
    sbi 0x05, 1  ; 0x1040: 29 9a
    ret  ; 0x1042: 08 95
