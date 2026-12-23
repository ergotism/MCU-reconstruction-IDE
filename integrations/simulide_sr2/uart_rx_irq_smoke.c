/* Generic AVR UART RX interrupt test: echo inside USART0_RX ISR. No Arduino
 * library, ring buffer or String; distinguishes receive-IRQ translation from
 * the already tested polling and transmit-IRQ paths. */
#include <avr/io.h>
#include <avr/interrupt.h>

ISR(USART0_RX_vect) {
    unsigned char ch = UDR0;
    while (!(UCSR0A & (1 << UDRE0))) {}
    UDR0 = ch;
}

int main(void) {
    UBRR0H = 0;
    UBRR0L = 16;
    UCSR0A = (1 << U2X0);
    UCSR0B = (1 << RXEN0) | (1 << TXEN0) | (1 << RXCIE0);
    UCSR0C = (1 << UCSZ01) | (1 << UCSZ00);
    sei();
    for (;;) {}
}
