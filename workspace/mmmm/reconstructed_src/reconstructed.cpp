/*
 * Readable C++ reconstruction of the reset-reachable stage6a path only.
 * Source: firmware.asm (ATmega328P, project F_CPU=16 MHz).
 *
 * It is not a translation of all bytes in the image: the large later code
 * region is not called from the reset path proved in stage6a_sram_isr_review.md.
 */
#include <stdint.h>
#include <stddef.h>
#include <avr/io.h>
#include <avr/interrupt.h>

#ifndef F_CPU
#define F_CPU 16000000UL
#endif

namespace reconstructed {

// Exact byte layout used by the ISR. Byte arrays intentionally avoid unaligned
// volatile uint32_t accesses and make the little-endian carry behavior explicit.
struct TimerState {
    uint8_t phase;          // SRAM offset 0x00 (image address 0x0100)
    uint8_t counter_a[4];   // SRAM offsets 0x01..0x04 (image 0x0101..0x0104)
    uint8_t counter_b[4];   // SRAM offsets 0x05..0x08 (image 0x0105..0x0108)
};
static_assert(sizeof(TimerState) == 9, "TimerState SRAM layout must be 9 bytes");
static_assert(offsetof(TimerState, counter_a) == 1, "counter A offset mismatch");
static_assert(offsetof(TimerState, counter_b) == 5, "counter B offset mismatch");

// Zero-initialized by AVR-GCC startup, corresponding to reset_handler clearing
// SRAM bytes 0x0100..0x0108. Linker places this state in .bss; unlike fixed
// absolute pointers, this does not collide with the C++ toolchain's own globals.
static volatile TimerState timer_state;

static void increment_le32(volatile uint8_t* bytes, uint8_t amount) {
    uint16_t carry = amount;
    for (uint8_t i = 0; i < 4 && carry != 0; ++i) {
        const uint16_t sum = static_cast<uint16_t>(bytes[i]) + carry;
        bytes[i] = static_cast<uint8_t>(sum);
        carry = static_cast<uint16_t>(sum >> 8);
    }
}

ISR(TIMER0_OVF_vect) {
    const uint8_t old_phase = timer_state.phase;
    const uint8_t plus_three = static_cast<uint8_t>(old_phase + 3u);
    const bool wrapped = plus_three >= 125u;

    // 0x86 == 3 - 125 modulo 256: advance phase by 3 modulo 125.
    timer_state.phase = wrapped
        ? static_cast<uint8_t>(old_phase + 0x86u)
        : plus_three;

    increment_le32(timer_state.counter_a, wrapped ? 2u : 1u);
    increment_le32(timer_state.counter_b, 1u);
}

static uint32_t timer0_snapshot() {
    const uint8_t saved_sreg = SREG;
    cli();

    uint32_t overflow_count = 0;
    for (uint8_t i = 0; i < 4; ++i) {
        overflow_count |= static_cast<uint32_t>(timer_state.counter_b[i]) << (8u * i);
    }
    const uint8_t timer_count = TCNT0;
    // Reconcile a pending overflow not yet reflected by the ISR.
    if ((TIFR0 & _BV(TOV0)) != 0 && timer_count != 0xFFu) {
        ++overflow_count;
    }

    SREG = saved_sreg;
    return ((overflow_count & 0x00FFFFFFUL) << 8) | timer_count;
}

// sub_01ba: 1000 waits of 1000 Timer0 counts; nominally ~4 s at 16 MHz / 64.
static void wait_original_interval() {
    uint32_t baseline = timer0_snapshot();
    for (uint16_t interval = 0; interval < 1000u; ++interval) {
        while (static_cast<uint32_t>(timer0_snapshot() - baseline) < 1000u) {
        }
        baseline += 1000u;
    }
}

// sub_00e0 uses flash constants to select data-space address 0x0025 (PORTB)
// and mask 0x20 (PB5), then performs an RMW set or clear according to arg.
// DDRB is not configured by the reset-reachable path, so after reset this
// changes PB5's internal pull-up state; it does not drive the pin as an output.
static void write_pb5_latch(bool high) {
    uint8_t port = PORTB;
    if (high) {
        port |= _BV(PORTB5);
    } else {
        port &= static_cast<uint8_t>(~_BV(PORTB5));
    }
    PORTB = port;
}

static void configure_peripherals_from_sub_02ba() {
    // The original executes SEI before configuring peripherals.
    sei();

    TCCR0A |= _BV(WGM01);
    TCCR0A |= _BV(WGM00);
    TCCR0B |= _BV(CS01);
    TCCR0B |= _BV(CS00);
    TIMSK0 |= _BV(TOIE0);

    TCCR1B = 0;
    TCCR1B |= _BV(CS11);
    TCCR1B |= _BV(CS10);
    TCCR1A |= _BV(WGM10);

    TCCR2B |= _BV(CS22);
    TCCR2A |= _BV(WGM20);

    ADCSRA |= _BV(ADPS2);
    ADCSRA |= _BV(ADPS1);
    ADCSRA |= _BV(ADPS0);
    ADCSRA |= _BV(ADEN);
    UCSR0B = 0;
}

}  // namespace reconstructed

int main() {
    reconstructed::configure_peripherals_from_sub_02ba();

    for (;;) {
        reconstructed::write_pb5_latch(true);
        reconstructed::wait_original_interval();
        reconstructed::write_pb5_latch(false);
        reconstructed::wait_original_interval();
    }
}
