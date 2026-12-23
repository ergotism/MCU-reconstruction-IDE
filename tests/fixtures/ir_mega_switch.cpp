// Источник фикстуры ir_mega_switch.asm: switch через eijmp, конструктор через __do_global_ctors,
// дальнее чтение flash (elpm). Сборка: avr-g++ -mmcu=atmega2560 -DF_CPU=16000000UL -Os ir_mega_switch.cpp
#include <avr/io.h>
#include <avr/pgmspace.h>

static const uint8_t table[] PROGMEM = {5, 6, 7};

struct Init {
  uint8_t seed;
  Init() : seed(PINC & 3) { DDRB = 0xFF; }
};
static Init init_;

int main() {
  for (;;) {
    switch ((PINA + init_.seed) & 7) {
      case 0: PORTB = 1; break;
      case 1: PORTC = 3; break;
      case 2: PORTD = 5; break;
      case 3: PORTE = 7; break;
      case 4: PORTF = 9; break;
      case 5: PORTG = pgm_read_byte_far(pgm_get_far_address(table) + 1); break;
      case 6: PORTH = 13; break;
    }
  }
}
