#include <avr/io.h>
#include <util/delay.h>

int main(void) {
    DDRB |= (1 << PB5);
    for (uint8_t i = 0; i < 6; ++i) {
        PORTB ^= (1 << PB5);
        _delay_ms(120);
    }
    while (1) {
        PORTB ^= (1 << PB5);
        _delay_ms(500);
    }
}
