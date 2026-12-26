/* Test-only ATmega328P BRBS/BRBC decision workload. No Arduino firmware.
 * r16 wraps through zero, so breq is both taken and not taken during a
 * bounded time window. The labelled instruction is an AVR single-word BRxx.
 */
.global main
.type main, @function
main:
    cbi 0x05, 0  /* PORTB0 low before enabling output on this test jig */
    sbi 0x04, 0  /* DDRB0 output; never leave the captured pin floating */
    ldi r16, 0
.Lloop:
    inc r16
.global branch_decision
.type branch_decision, @function
branch_decision:
    breq .Lzero
    rjmp .Lloop
.Lzero:
    sbi 0x05, 0  /* visible positive control for the taken branch */
    cbi 0x05, 0
    rjmp .Lloop
