/* Independent test-only AVR: selected terminal byte -> GPIO edge + UART reply.
 * This is NOT the user's firmware and does not assume any command parser.
 * The pin is chosen by the circuit fixture, never by the IR/C++ generator.
 */
#include <avr/io.h>
#include <stdint.h>

static void send_byte(uint8_t byte) {
    while (!(UCSR0A & (1 << UDRE0))) {}
    UDR0 = byte;
}

int main(void) {
    DDRD |= (1 << DDD7);
    PORTD &= ~(1 << PORTD7);
    UBRR0H = 0;
    UBRR0L = 16;
    UCSR0A = (1 << U2X0);
    UCSR0B = (1 << RXEN0) | (1 << TXEN0);
    UCSR0C = (1 << UCSZ01) | (1 << UCSZ00);
    send_byte('R'); /* explicit readiness marker for this isolated fixture */
    for (;;) {
        while (!(UCSR0A & (1 << RXC0))) {}
        uint8_t byte = UDR0;
        if (byte == 'H') {
            PORTD |= (1 << PORTD7);
            send_byte('H');
        } else if (byte == 'L') {
            PORTD &= ~(1 << PORTD7);
            send_byte('L');
        }
    }
}
