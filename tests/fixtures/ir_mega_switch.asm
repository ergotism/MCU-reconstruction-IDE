; ==========================================================================
; RECONSTRUCTED GNU ASSEMBLY DUMP (MCU RECONSTRUCTION IDE)
; Source: avr-gcc 7.3.0 -Os build of ir_mega_switch.cpp (atmega2560, 16 MHz)
; Target: ATMEGA2560 (avr6)
; ==========================================================================
.section .text,"ax",@progbits
.global __vectors
.global reset_handler

__vectors:

__vectors_start:
    jmp reset_handler  ; 0x0000: 0c 94 85 00  ; Vector 0x0000: RESET
    jmp ISR_INT0  ; 0x0004: 0c 94 a9 00  ; Vector 0x0004: INT0
    jmp ISR_INT0  ; 0x0008: 0c 94 a9 00  ; Vector 0x0008: INT1
    jmp ISR_INT0  ; 0x000C: 0c 94 a9 00  ; Vector 0x000C: INT2
    jmp ISR_INT0  ; 0x0010: 0c 94 a9 00  ; Vector 0x0010: INT3
    jmp ISR_INT0  ; 0x0014: 0c 94 a9 00  ; Vector 0x0014: INT4
    jmp ISR_INT0  ; 0x0018: 0c 94 a9 00  ; Vector 0x0018: INT5
    jmp ISR_INT0  ; 0x001C: 0c 94 a9 00  ; Vector 0x001C: INT6
    jmp ISR_INT0  ; 0x0020: 0c 94 a9 00  ; Vector 0x0020: INT7
    jmp ISR_INT0  ; 0x0024: 0c 94 a9 00  ; Vector 0x0024: PCINT0
    jmp ISR_INT0  ; 0x0028: 0c 94 a9 00  ; Vector 0x0028: PCINT1
    jmp ISR_INT0  ; 0x002C: 0c 94 a9 00  ; Vector 0x002C: PCINT2
    jmp ISR_INT0  ; 0x0030: 0c 94 a9 00  ; Vector 0x0030: WDT
    jmp ISR_INT0  ; 0x0034: 0c 94 a9 00  ; Vector 0x0034: TIMER2_COMPA
    jmp ISR_INT0  ; 0x0038: 0c 94 a9 00  ; Vector 0x0038: TIMER2_COMPB
    jmp ISR_INT0  ; 0x003C: 0c 94 a9 00  ; Vector 0x003C: TIMER2_OVF
    jmp ISR_INT0  ; 0x0040: 0c 94 a9 00  ; Vector 0x0040: TIMER1_CAPT
    jmp ISR_INT0  ; 0x0044: 0c 94 a9 00  ; Vector 0x0044: TIMER1_COMPA
    jmp ISR_INT0  ; 0x0048: 0c 94 a9 00  ; Vector 0x0048: TIMER1_COMPB
    jmp ISR_INT0  ; 0x004C: 0c 94 a9 00  ; Vector 0x004C: TIMER1_COMPC
    jmp ISR_INT0  ; 0x0050: 0c 94 a9 00  ; Vector 0x0050: TIMER1_OVF
    jmp ISR_INT0  ; 0x0054: 0c 94 a9 00  ; Vector 0x0054: TIMER0_COMPA
    jmp ISR_INT0  ; 0x0058: 0c 94 a9 00  ; Vector 0x0058: TIMER0_COMPB
    jmp ISR_INT0  ; 0x005C: 0c 94 a9 00  ; Vector 0x005C: TIMER0_OVF
    jmp ISR_INT0  ; 0x0060: 0c 94 a9 00  ; Vector 0x0060: SPI_STC
    jmp ISR_INT0  ; 0x0064: 0c 94 a9 00  ; Vector 0x0064: USART0_RX
    jmp ISR_INT0  ; 0x0068: 0c 94 a9 00  ; Vector 0x0068: USART0_UDRE
    jmp ISR_INT0  ; 0x006C: 0c 94 a9 00  ; Vector 0x006C: USART0_TX
    jmp ISR_INT0  ; 0x0070: 0c 94 a9 00  ; Vector 0x0070: ANALOG_COMP
    jmp ISR_INT0  ; 0x0074: 0c 94 a9 00  ; Vector 0x0074: ADC
    jmp ISR_INT0  ; 0x0078: 0c 94 a9 00  ; Vector 0x0078: EE_READY
    jmp ISR_INT0  ; 0x007C: 0c 94 a9 00  ; Vector 0x007C: TIMER3_CAPT
    jmp ISR_INT0  ; 0x0080: 0c 94 a9 00  ; Vector 0x0080: TIMER3_COMPA
    jmp ISR_INT0  ; 0x0084: 0c 94 a9 00  ; Vector 0x0084: TIMER3_COMPB
    jmp ISR_INT0  ; 0x0088: 0c 94 a9 00  ; Vector 0x0088: TIMER3_COMPC
    jmp ISR_INT0  ; 0x008C: 0c 94 a9 00  ; Vector 0x008C: TIMER3_OVF
    jmp ISR_INT0  ; 0x0090: 0c 94 a9 00  ; Vector 0x0090: USART1_RX
    jmp ISR_INT0  ; 0x0094: 0c 94 a9 00  ; Vector 0x0094: USART1_UDRE
    jmp ISR_INT0  ; 0x0098: 0c 94 a9 00  ; Vector 0x0098: USART1_TX
    jmp ISR_INT0  ; 0x009C: 0c 94 a9 00  ; Vector 0x009C: TWI
    jmp ISR_INT0  ; 0x00A0: 0c 94 a9 00  ; Vector 0x00A0: SPM_READY
    jmp ISR_INT0  ; 0x00A4: 0c 94 a9 00  ; Vector 0x00A4: TIMER4_CAPT
    jmp ISR_INT0  ; 0x00A8: 0c 94 a9 00  ; Vector 0x00A8: TIMER4_COMPA
    jmp ISR_INT0  ; 0x00AC: 0c 94 a9 00  ; Vector 0x00AC: TIMER4_COMPB
    jmp ISR_INT0  ; 0x00B0: 0c 94 a9 00  ; Vector 0x00B0: TIMER4_COMPC
    jmp ISR_INT0  ; 0x00B4: 0c 94 a9 00  ; Vector 0x00B4: TIMER4_OVF
    jmp ISR_INT0  ; 0x00B8: 0c 94 a9 00  ; Vector 0x00B8: TIMER5_CAPT
    jmp ISR_INT0  ; 0x00BC: 0c 94 a9 00  ; Vector 0x00BC: TIMER5_COMPA
    jmp ISR_INT0  ; 0x00C0: 0c 94 a9 00  ; Vector 0x00C0: TIMER5_COMPB
    jmp ISR_INT0  ; 0x00C4: 0c 94 a9 00  ; Vector 0x00C4: TIMER5_COMPC
    jmp ISR_INT0  ; 0x00C8: 0c 94 a9 00  ; Vector 0x00C8: TIMER5_OVF
    jmp ISR_INT0  ; 0x00CC: 0c 94 a9 00  ; Vector 0x00CC: USART2_RX
    jmp ISR_INT0  ; 0x00D0: 0c 94 a9 00  ; Vector 0x00D0: USART2_UDRE
    jmp ISR_INT0  ; 0x00D4: 0c 94 a9 00  ; Vector 0x00D4: USART2_TX
    jmp ISR_INT0  ; 0x00D8: 0c 94 a9 00  ; Vector 0x00D8: USART3_RX
    jmp ISR_INT0  ; 0x00DC: 0c 94 a9 00  ; Vector 0x00DC: USART3_UDRE
    jmp ISR_INT0  ; 0x00E0: 0c 94 a9 00  ; Vector 0x00E0: USART3_TX
    jmp loc_019c  ; 0x00E4: 0c 94 ce 00
    jmp loc_018c  ; 0x00E8: 0c 94 c6 00
    jmp loc_0190  ; 0x00EC: 0c 94 c8 00
    jmp loc_0194  ; 0x00F0: 0c 94 ca 00
    jmp loc_0198  ; 0x00F4: 0c 94 cc 00
    jmp loc_01a0  ; 0x00F8: 0c 94 d0 00
    jmp loc_01b8  ; 0x00FC: 0c 94 dc 00
    jmp loc_01be  ; 0x0100: 0c 94 df 00
    cpc r0, r21  ; 0x0104: 05 06
    .byte 0x07, 0x00  ; 0x0106: raw data (.word)
    .byte 0xdf, 0x00  ; 0x0108: raw data (.word)

reset_handler:
    eor r1, r1  ; 0x010A: 11 24
    out 0x3f, r1  ; 0x010C: 1f be
    ldi r28, 0xFF  ; 0x010E: cf ef
    ldi r29, 0x21  ; 0x0110: d1 e2
    out 0x3e, r29  ; 0x0112: de bf
    out 0x3d, r28  ; 0x0114: cd bf
    ldi r16, 0x00  ; 0x0116: 00 e0
    out 0x3c, r16  ; 0x0118: 0c bf
    ldi r18, 0x02  ; 0x011A: 22 e0
    ldi r26, 0x00  ; 0x011C: a0 e0
    ldi r27, 0x02  ; 0x011E: b2 e0
    rjmp loc_0124  ; 0x0120: 01 c0

loc_0122:
    st X+, r1  ; 0x0122: 1d 92

loc_0124:
    cpi r26, 0x01  ; 0x0124: a1 30
    cpc r27, r18  ; 0x0126: b2 07
    brne loc_0122  ; 0x0128: e1 f7
    ldi r17, 0x00  ; 0x012A: 10 e0
    ldi r28, 0x85  ; 0x012C: c5 e8
    ldi r29, 0x00  ; 0x012E: d0 e0
    ldi r16, 0x00  ; 0x0130: 00 e0
    rjmp loc_0140  ; 0x0132: 06 c0

loc_0134:
    sbiw r28, 0x01  ; 0x0134: 21 97
    sbc r16, r1  ; 0x0136: 01 09
    mov r24, r16  ; 0x0138: 80 2f
    movw r30, r28  ; 0x013A: fe 01
    call sub_01cc  ; 0x013C: 0e 94 e6 00

loc_0140:
    cpi r28, 0x84  ; 0x0140: c4 38
    cpc r29, r17  ; 0x0142: d1 07
    ldi r24, 0x00  ; 0x0144: 80 e0
    cpc r16, r24  ; 0x0146: 08 07
    brne loc_0134  ; 0x0148: a9 f7
    call sub_0156  ; 0x014A: 0e 94 ab 00
    jmp loc_01dc  ; 0x014E: 0c 94 ee 00

ISR_INT0:
    jmp __vectors_start  ; 0x0152: 0c 94 00 00

sub_0156:
    ldi r18, 0x0D  ; 0x0156: 2d e0
    ldi r19, 0x09  ; 0x0158: 39 e0
    ldi r20, 0x07  ; 0x015A: 47 e0
    ldi r21, 0x05  ; 0x015C: 55 e0
    ldi r22, 0x03  ; 0x015E: 63 e0
    ldi r23, 0x01  ; 0x0160: 71 e0

loc_0162:
    lds r24, 0x0200  ; 0x0162: 80 91 00 02

loc_0166:
    in r30, 0x00  ; 0x0166: e0 b1
    add r30, r24  ; 0x0168: e8 0f
    andi r30, 0x07  ; 0x016A: e7 70
    cpi r30, 0x07  ; 0x016C: e7 30
    brcc loc_0166  ; 0x016E: d8 f7
    ldi r31, 0x00  ; 0x0170: f0 e0
    eor r24, r24  ; 0x0172: 88 27
    subi r30, 0x41  ; 0x0174: e1 54
    sbci r31, 0xFF  ; 0x0176: ff 4f
    sbci r24, 0xFF  ; 0x0178: 8f 4f
    jmp sub_01cc  ; 0x017A: 0c 94 e6 00
    .byte 0xc6, 0x00  ; 0x017E: raw data (.word)
    .byte 0xc8, 0x00  ; 0x0180: raw data (.word)
    .byte 0xca, 0x00  ; 0x0182: raw data (.word)
    .byte 0xcc, 0x00  ; 0x0184: raw data (.word)
    .byte 0xce, 0x00  ; 0x0186: raw data (.word)
    .byte 0xd0, 0x00  ; 0x0188: raw data (.word)
    .byte 0xdc, 0x00  ; 0x018A: raw data (.word)

loc_018c:
    out 0x05, r23  ; 0x018C: 75 b9
    rjmp loc_0162  ; 0x018E: e9 cf

loc_0190:
    out 0x08, r22  ; 0x0190: 68 b9
    rjmp loc_0162  ; 0x0192: e7 cf

loc_0194:
    out 0x0b, r21  ; 0x0194: 5b b9
    rjmp loc_0162  ; 0x0196: e5 cf

loc_0198:
    out 0x0e, r20  ; 0x0198: 4e b9
    rjmp loc_0162  ; 0x019A: e3 cf

loc_019c:
    out 0x11, r19  ; 0x019C: 31 bb
    rjmp loc_0162  ; 0x019E: e1 cf

loc_01a0:
    ldi r24, 0x04  ; 0x01A0: 84 e0
    ldi r25, 0x01  ; 0x01A2: 91 e0
    ldi r26, 0x00  ; 0x01A4: a0 e0
    eor r27, r27  ; 0x01A6: bb 27
    adiw r24, 0x01  ; 0x01A8: 01 96
    adc r26, r1  ; 0x01AA: a1 1d
    adc r27, r1  ; 0x01AC: b1 1d
    out 0x3b, r26  ; 0x01AE: ab bf
    movw r30, r24  ; 0x01B0: fc 01
    elpm r24, Z+  ; 0x01B2: 87 91
    out 0x14, r24  ; 0x01B4: 84 bb
    rjmp loc_0162  ; 0x01B6: d5 cf

loc_01b8:
    sts 0x0102, r18  ; 0x01B8: 20 93 02 01
    rjmp loc_0162  ; 0x01BC: d2 cf

loc_01be:
    in r24, 0x06  ; 0x01BE: 86 b1
    andi r24, 0x03  ; 0x01C0: 83 70
    sts 0x0200, r24  ; 0x01C2: 80 93 00 02
    ldi r24, 0xFF  ; 0x01C6: 8f ef
    out 0x04, r24  ; 0x01C8: 84 b9
    ret  ; 0x01CA: 08 95

sub_01cc:
    add r30, r30  ; 0x01CC: ee 0f
    adc r31, r31  ; 0x01CE: ff 1f
    adc r24, r24  ; 0x01D0: 88 1f
    out 0x3b, r24  ; 0x01D2: 8b bf
    elpm r0, Z+  ; 0x01D4: 07 90
    elpm r31, Z  ; 0x01D6: f6 91
    mov r30, r0  ; 0x01D8: e0 2d
    eijmp  ; 0x01DA: 19 94

loc_01dc:
    cli  ; 0x01DC: f8 94

loc_01de:
    rjmp loc_01de  ; 0x01DE: ff cf
