/* AVR UART interrupt-driven transmit regression. Tests general ISR + SRAM
 * interaction, unlike the polling-only echo fixture. Not convey15 firmware. */
#include <avr/io.h>
#include <avr/interrupt.h>

static volatile unsigned char tx_data[] = {'I', 'R', 'Q', '\r', '\n'};
static volatile unsigned char tx_index;

ISR(USART0_UDRE_vect) {
    if (tx_index < sizeof(tx_data)) UDR0 = tx_data[tx_index++];
    else UCSR0B &= (unsigned char)~(1 << UDRIE0);
}

int main(void) {
    UBRR0H = 0;
    UBRR0L = 16;
    UCSR0A = (1 << U2X0);
    UCSR0B = (1 << RXEN0) | (1 << TXEN0) | (1 << UDRIE0);
    UCSR0C = (1 << UCSZ01) | (1 << UCSZ00);
    sei();
    for (;;) {
        while (!(UCSR0A & (1 << RXC0))) {}
        while (!(UCSR0A & (1 << UDRE0))) {}
        UDR0 = UDR0; /* only a transport stimulus; ISR is the important path */
    }
}
