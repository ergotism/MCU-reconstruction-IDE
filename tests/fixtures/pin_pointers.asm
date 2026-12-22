; ==========================================================================
; RECONSTRUCTED GNU ASSEMBLY DUMP (MCU RECONSTRUCTION IDE)
; Source: avr-gcc 7.3.0 -Os build of pin_pointers.cpp (atmega328p, 16 MHz)
; Target: ATMEGA328P (avr5)
; ==========================================================================
.section .text,"ax",@progbits
.global __vectors
.global reset_handler

__vectors:

__vectors_start:
    jmp reset_handler  ; 0x0000: 0c 94 34 00  ; Vector 0x0000: RESET
    jmp ISR_INT0  ; 0x0004: 0c 94 51 00  ; Vector 0x0004: INT0
    jmp ISR_INT0  ; 0x0008: 0c 94 51 00  ; Vector 0x0008: INT1
    jmp ISR_INT0  ; 0x000C: 0c 94 51 00  ; Vector 0x000C: PCINT0
    jmp ISR_INT0  ; 0x0010: 0c 94 51 00  ; Vector 0x0010: PCINT1
    jmp ISR_INT0  ; 0x0014: 0c 94 51 00  ; Vector 0x0014: PCINT2
    jmp ISR_INT0  ; 0x0018: 0c 94 51 00  ; Vector 0x0018: WDT
    jmp ISR_INT0  ; 0x001C: 0c 94 51 00  ; Vector 0x001C: TIMER2_COMPA
    jmp ISR_INT0  ; 0x0020: 0c 94 51 00  ; Vector 0x0020: TIMER2_COMPB
    jmp ISR_INT0  ; 0x0024: 0c 94 51 00  ; Vector 0x0024: TIMER2_OVF
    jmp ISR_INT0  ; 0x0028: 0c 94 51 00  ; Vector 0x0028: TIMER1_CAPT
    jmp ISR_INT0  ; 0x002C: 0c 94 51 00  ; Vector 0x002C: TIMER1_COMPA
    jmp ISR_INT0  ; 0x0030: 0c 94 51 00  ; Vector 0x0030: TIMER1_COMPB
    jmp ISR_INT0  ; 0x0034: 0c 94 51 00  ; Vector 0x0034: TIMER1_OVF
    jmp ISR_INT0  ; 0x0038: 0c 94 51 00  ; Vector 0x0038: TIMER0_COMPA
    jmp ISR_INT0  ; 0x003C: 0c 94 51 00  ; Vector 0x003C: TIMER0_COMPB
    jmp ISR_INT0  ; 0x0040: 0c 94 51 00  ; Vector 0x0040: TIMER0_OVF
    jmp ISR_INT0  ; 0x0044: 0c 94 51 00  ; Vector 0x0044: SPI_STC
    jmp ISR_INT0  ; 0x0048: 0c 94 51 00  ; Vector 0x0048: USART_RX
    jmp ISR_INT0  ; 0x004C: 0c 94 51 00  ; Vector 0x004C: USART_UDRE
    jmp ISR_INT0  ; 0x0050: 0c 94 51 00  ; Vector 0x0050: USART_TX
    jmp ISR_INT0  ; 0x0054: 0c 94 51 00  ; Vector 0x0054: ADC
    jmp ISR_INT0  ; 0x0058: 0c 94 51 00  ; Vector 0x0058: EE_READY
    jmp ISR_INT0  ; 0x005C: 0c 94 51 00  ; Vector 0x005C: ANALOG_COMP
    jmp ISR_INT0  ; 0x0060: 0c 94 51 00  ; Vector 0x0060: TWI
    jmp ISR_INT0  ; 0x0064: 0c 94 51 00  ; Vector 0x0064: SPM_READY

reset_handler:
    eor r1, r1  ; 0x0068: 11 24
    out 0x3f, r1  ; 0x006A: 1f be
    ldi r28, 0xFF  ; 0x006C: cf ef
    ldi r29, 0x08  ; 0x006E: d8 e0
    out 0x3e, r29  ; 0x0070: de bf
    out 0x3d, r28  ; 0x0072: cd bf
    ldi r17, 0x01  ; 0x0074: 11 e0
    ldi r26, 0x00  ; 0x0076: a0 e0
    ldi r27, 0x01  ; 0x0078: b1 e0
    ldi r30, 0x2E  ; 0x007A: ee e2
    ldi r31, 0x01  ; 0x007C: f1 e0
    rjmp loc_0084  ; 0x007E: 02 c0

loc_0080:
    lpm r0, Z+  ; 0x0080: 05 90
    st X+, r0  ; 0x0082: 0d 92

loc_0084:
    cpi r26, 0x0C  ; 0x0084: ac 30
    cpc r27, r17  ; 0x0086: b1 07
    brne loc_0080  ; 0x0088: d9 f7
    ldi r18, 0x01  ; 0x008A: 21 e0
    ldi r26, 0x0C  ; 0x008C: ac e0
    ldi r27, 0x01  ; 0x008E: b1 e0
    rjmp loc_0094  ; 0x0090: 01 c0

loc_0092:
    st X+, r1  ; 0x0092: 1d 92

loc_0094:
    cpi r26, 0x14  ; 0x0094: a4 31
    cpc r27, r18  ; 0x0096: b2 07
    brne loc_0092  ; 0x0098: e1 f7
    call sub_00a6  ; 0x009A: 0e 94 53 00
    jmp loc_012a  ; 0x009E: 0c 94 95 00

ISR_INT0:
    jmp __vectors_start  ; 0x00A2: 0c 94 00 00

sub_00a6:
    ldi r24, 0x20  ; 0x00A6: 80 e2
    out 0x04, r24  ; 0x00A8: 84 b9
    ldi r20, 0x03  ; 0x00AA: 43 e0

loc_00ac:
    in r30, 0x26  ; 0x00AC: e6 b5
    mov r24, r30  ; 0x00AE: 8e 2f
    mov r22, r20  ; 0x00B0: 64 2f
    call sub_0112  ; 0x00B2: 0e 94 89 00
    mov r26, r25  ; 0x00B6: a9 2f
    ldi r27, 0x00  ; 0x00B8: b0 e0
    add r26, r26  ; 0x00BA: aa 0f
    adc r27, r27  ; 0x00BC: bb 1f
    subi r26, 0xFA  ; 0x00BE: aa 5f
    sbci r27, 0xFE  ; 0x00C0: be 4f
    ld r0, X+  ; 0x00C2: 0d 90
    ld r27, X  ; 0x00C4: bc 91
    mov r26, r0  ; 0x00C6: a0 2d
    ld r24, X  ; 0x00C8: 8c 91
    ori r24, 0x20  ; 0x00CA: 80 62
    st X, r24  ; 0x00CC: 8c 93
    mov r18, r30  ; 0x00CE: 2e 2f
    andi r18, 0x01  ; 0x00D0: 21 70
    ldi r19, 0x00  ; 0x00D2: 30 e0
    movw r26, r18  ; 0x00D4: d9 01
    add r26, r26  ; 0x00D6: aa 0f
    adc r27, r27  ; 0x00D8: bb 1f
    add r26, r18  ; 0x00DA: a2 0f
    adc r27, r19  ; 0x00DC: b3 1f
    subi r26, 0x00  ; 0x00DE: a0 50
    sbci r27, 0xFF  ; 0x00E0: bf 4f
    ld r28, X+  ; 0x00E2: cd 91
    ld r29, X  ; 0x00E4: dc 91
    sbiw r26, 0x01  ; 0x00E6: 11 97
    ld r24, Y  ; 0x00E8: 88 81
    adiw r26, 0x02  ; 0x00EA: 12 96
    ld r25, X  ; 0x00EC: 9c 91
    eor r24, r25  ; 0x00EE: 89 27
    st Y, r24  ; 0x00F0: 88 83
    andi r30, 0x07  ; 0x00F2: e7 70
    ldi r31, 0x00  ; 0x00F4: f0 e0
    subi r30, 0xF4  ; 0x00F6: e4 5f
    sbci r31, 0xFE  ; 0x00F8: fe 4f
    ld r24, Z  ; 0x00FA: 80 81
    ori r24, 0x01  ; 0x00FC: 81 60
    st Z, r24  ; 0x00FE: 80 83
    lds r30, 0x00B2  ; 0x0100: e0 91 b2 00
    andi r30, 0x07  ; 0x0104: e7 70
    ldi r31, 0x00  ; 0x0106: f0 e0
    subi r30, 0xF4  ; 0x0108: e4 5f
    sbci r31, 0xFE  ; 0x010A: fe 4f
    ld r24, Z  ; 0x010C: 80 81
    out 0x05, r24  ; 0x010E: 85 b9
    rjmp loc_00ac  ; 0x0110: cd cf

sub_0112:
    sub r25, r25  ; 0x0112: 99 1b
    ldi r23, 0x09  ; 0x0114: 79 e0
    rjmp loc_0120  ; 0x0116: 04 c0

loc_0118:
    adc r25, r25  ; 0x0118: 99 1f
    cp r25, r22  ; 0x011A: 96 17
    brcs loc_0120  ; 0x011C: 08 f0
    sub r25, r22  ; 0x011E: 96 1b

loc_0120:
    adc r24, r24  ; 0x0120: 88 1f
    dec r23  ; 0x0122: 7a 95
    brne loc_0118  ; 0x0124: c9 f7
    com r24  ; 0x0126: 80 95
    ret  ; 0x0128: 08 95

loc_012a:
    cli  ; 0x012A: f8 94

loc_012c:
    rjmp loc_012c  ; 0x012C: ff cf
    .byte 0x25, 0x00  ; 0x012E: raw data (.word)
    or r16, r17  ; 0x0130: 01 2b
    cpc r0, r0  ; 0x0132: 00 04
    .byte 0x25, 0x00  ; 0x0134: raw data (.word)
    .byte 0x28, 0x00  ; 0x0136: raw data (.word)
    .byte 0x2b, 0x00  ; 0x0138: raw data (.word)
