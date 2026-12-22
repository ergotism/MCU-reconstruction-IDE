#include <avr/io.h>
#include <avr/interrupt.h>
#include <avr/pgmspace.h>
#include <stdint.h>
volatile uint8_t ticks;
const uint8_t table[4] PROGMEM = {1, 2, 4, 8};
ISR(TIMER2_COMPA_vect) { ticks++; }
__attribute__((noinline)) uint8_t pick(uint8_t i) { return pgm_read_byte(&table[i & 3]); }
int main() {
  DDRB = 0x0F;
  TCCR2A = _BV(WGM21); OCR2A = 249; TIMSK2 = _BV(OCIE2A); TCCR2B = _BV(CS22);
  sei();
  for (uint8_t i = 0;; i++) {
    PORTB = pick(i);
    while (ticks < 10) {}
    ticks = 0;
  }
}
