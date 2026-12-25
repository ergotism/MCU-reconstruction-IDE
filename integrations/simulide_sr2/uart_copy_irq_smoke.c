/* Independent AVR boundary probe: a PROGMEM-to-volatile-SRAM copy loop runs
 * while USART RX interrupts echo terminal bytes. No Arduino library, pins,
 * source firmware addresses, or production generator changes are involved.
 */
#include <avr/io.h>
#include <avr/interrupt.h>
#include <avr/pgmspace.h>

static const unsigned char source_bytes[32] PROGMEM = {
    0x21, 0x42, 0x63, 0x84, 0xA5, 0xC6, 0xE7, 0x08,
    0x19, 0x3A, 0x5B, 0x7C, 0x9D, 0xBE, 0xDF, 0xF0,
    0x11, 0x32, 0x53, 0x74, 0x95, 0xB6, 0xD7, 0xF8,
    0x09, 0x2A, 0x4B, 0x6C, 0x8D, 0xAE, 0xCF, 0xE0
};
static volatile unsigned char destination[32];
static volatile unsigned char received_checksum;

ISR(USART0_RX_vect) {
    unsigned char ch = UDR0;
    received_checksum ^= ch;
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
    for (;;) {
        volatile unsigned char *out = destination;
        for (unsigned char i = 0; i < sizeof(source_bytes); ++i)
            *out++ = pgm_read_byte(source_bytes + i);
        if (received_checksum == 0xFF) destination[0] = received_checksum;
    }
}
