/* Generic AVR UART regression: the banner uses a pointer initialized in
 * .data to a .rodata string. Exercises reset-time flash->SRAM copy, pointer
 * dereference, and UART without the Arduino libraries or convey15 parser. */
#include <avr/io.h>

const char *banner = "DATA_OK\r\n";

static void send_byte(unsigned char c) {
    while (!(UCSR0A & (1 << UDRE0))) {}
    UDR0 = c;
}

int main(void) {
    UBRR0H = 0;
    UBRR0L = 16;
    UCSR0A = (1 << U2X0);
    UCSR0B = (1 << RXEN0) | (1 << TXEN0);
    UCSR0C = (1 << UCSZ01) | (1 << UCSZ00);
    for (const char *p = banner; *p; ++p) send_byte(*p);
    for (;;) {
        while (!(UCSR0A & (1 << RXC0))) {}
        send_byte(UDR0);
    }
}
