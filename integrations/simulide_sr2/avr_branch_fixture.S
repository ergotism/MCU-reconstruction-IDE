/* Test-only ATmega328P BRBS/BRBC decision workload. No Arduino firmware.
 * r16 wraps through zero, so breq is both taken and not taken during a
 * bounded time window. The labelled instruction is an AVR single-word BRxx.
 */
.global main
.type main, @function
main:
    ldi r16, 0
.Lloop:
    inc r16
.global branch_decision
.type branch_decision, @function
branch_decision:
    breq .Lzero
    rjmp .Lloop
.Lzero:
    rjmp .Lloop
