// Источник фикстуры pin_pointers.asm: порт выбирается через указатель из таблицы в SRAM.
// Сборка: avr-g++ -mmcu=atmega328p -DF_CPU=16000000UL -Os pin_pointers.cpp
#include <avr/io.h>
volatile uint8_t *outputs[3] = {&PORTB, &PORTC, &PORTD};
struct Led { volatile uint8_t *port; uint8_t mask; };
Led leds[2] = {{&PORTB, 1}, {&PORTD, 4}};
uint8_t flags[8];
int main() {
  DDRB = 0x20;
  for (;;) {
    uint8_t i = TCNT0;
    *outputs[i % 3] |= _BV(5);
    *leds[i & 1].port ^= leds[i & 1].mask;
    flags[i & 7] |= 1;
    PORTB = flags[TCNT2 & 7];
  }
}
