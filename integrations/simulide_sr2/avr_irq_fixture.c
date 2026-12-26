/* Independent test-only ATmega328P timer interrupt workload.
 * No Arduino runtime, parser, reconstructed firmware or product optimization.
 * It drives PB0 on the existing synthetic 328P jig so the ISR can be
 * exercised and checked under same-HEX simulated timing.
 */
#include <avr/io.h>
#include <avr/interrupt.h>

static volatile uint8_t ticks;

ISR(TIMER0_OVF_vect)
{
    ++ticks;
    PORTB ^= _BV(PB0);
}

int main(void)
{
    DDRB |= _BV(DDB0);
    TCCR0B = _BV(CS00);
    TIMSK0 = _BV(TOIE0);
    sei();
    for (;;) {
        __asm__ __volatile__("nop");
    }
}
