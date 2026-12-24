/* Test-only generic startup benchmark: PROGMEM -> volatile SRAM before UART.
 * Compile with COPY_BYTES=32, 256 or 512 to measure how the same source
 * pattern scales, without putting a firmware-specific fast path in the IDE.
 * No pin, Arduino library, parser, or private MCU register shortcut is used.
 */
#include <avr/io.h>
#include <avr/pgmspace.h>
#include <stdint.h>

#ifndef COPY_BYTES
#error COPY_BYTES must be specified explicitly
#endif
#if COPY_BYTES != 32 && COPY_BYTES != 256 && COPY_BYTES != 512
#error Unsupported test fixture length
#endif

static const uint8_t source[COPY_BYTES] PROGMEM = {
    [0 ... COPY_BYTES - 1] = 0xA5
};
static volatile uint8_t destination[COPY_BYTES];

static void send_byte(uint8_t value) {
    while (!(UCSR0A & (1 << UDRE0))) {}
    UDR0 = value;
}

int main(void) {
    volatile uint8_t *out = destination;
    for (uint16_t index = 0; index < COPY_BYTES; ++index)
        *out++ = pgm_read_byte(source + index);
    /* The volatile reads make the copy's data observable even at -Os. */
    if (destination[0] != 0xA5 || destination[COPY_BYTES - 1] != 0xA5)
        for (;;) {}

    UBRR0H = 0;
    UBRR0L = 16;
    UCSR0A = (1 << U2X0);
    UCSR0B = (1 << RXEN0) | (1 << TXEN0);
    UCSR0C = (1 << UCSZ01) | (1 << UCSZ00);
    send_byte('K');
    for (;;) {
        while (!(UCSR0A & (1 << RXC0))) {}
        send_byte(UDR0);
    }
}
