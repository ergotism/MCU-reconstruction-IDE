/* Independent atmega328p AVR-GCC ABI control: first uint16_t in r25:r24.
 * One out-of-line function entered with three known constants. Visible PB0
 * toggles continuously to prevent a silent/unobservable VCD control.
 */
#include <avr/io.h>
#include <stdint.h>

volatile uint16_t sampled;
__attribute__((noinline, used)) void address_entry(uint16_t a) {
    sampled = a;
    PORTB ^= _BV(PB0);
}
int main(void) {
    DDRB |= _BV(DDB0);
    for (;;) {
        address_entry(0x0013);  /* register bin */
        address_entry(0x0035);  /* IO bin */
        address_entry(0x0123);  /* virtual-data bin */
        address_entry(0x0380);  /* virtual-stack bin */
        for (volatile uint8_t pause = 0; pause < 80; ++pause) { }
    }
}
