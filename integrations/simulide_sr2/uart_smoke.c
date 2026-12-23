/* Test-only ATmega2560 UART0 echo. Not convey15 and not a real board model.
 * Build both -DINVERT=0 (echo) and -DINVERT=1 (different output). */
#include <avr/io.h>
#ifndef INVERT
#define INVERT 0
#endif
static void send_byte(unsigned char c) {
    while (!(UCSR0A & (1 << UDRE0))) {}
    UDR0 = c;
}
int main(void) {
    UBRR0H = 0;
    UBRR0L = 16;  /* double-speed: 16 MHz / (8 * 17) ~= 117647 baud */
    UCSR0A = (1 << U2X0);
    UCSR0B = (1 << RXEN0) | (1 << TXEN0);
    UCSR0C = (1 << UCSZ01) | (1 << UCSZ00);
    for (;;) {
        while (!(UCSR0A & (1 << RXC0))) {}
        unsigned char c = UDR0;
        send_byte(INVERT ? 'X' : c);
        if (c == '\n') send_byte('!');
    }
}
