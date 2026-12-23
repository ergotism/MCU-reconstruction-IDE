// Источник фикстуры pin_mega_ram.asm: номер пина и указатель на функцию в SRAM, каналы АЦП
// из прерывания на ATmega2560.
// Сборка: avr-gcc -mmcu=atmega2560 -DF_CPU=16000000UL -Os -Wl,--section-start=.decoy=0x1000
//         -Wl,--section-start=.hook=0x1040 pin_mega_ram.c
#include <avr/interrupt.h>
#include <avr/io.h>
#include <avr/pgmspace.h>

// Таблицы пинов, как в ядре Arduino. Элемент 255 — то, что digitalWrite(255)
// читает за концом настоящей таблицы: случайный порт и маска.
const uint8_t pin_port[256] PROGMEM = {[9] = 1, [255] = 2};
const uint8_t pin_mask[256] PROGMEM = {[9] = _BV(PH6), [255] = _BV(PE4)};
const uint16_t port_out[3] PROGMEM = {0, 0x102 /* PORTH */, 0x2E /* PORTE */};

volatile uint8_t beep_pin = 255;  // как tone_pins: номер пина или 255
volatile uint8_t beep_on = 1;     // соседняя ячейка, пишется в другой функции
static void (*volatile hook)(void);

__attribute__((noinline)) static void pin_low(uint8_t pin) {
  uint8_t port = pgm_read_byte(&pin_port[pin]);
  if (!port) return;
  volatile uint8_t *out = (volatile uint8_t *)pgm_read_word(&port_out[port]);
  *out &= ~pgm_read_byte(&pin_mask[pin]);
}

// При смешивании байтов указателя из разных записей получается адрес этой функции.
__attribute__((section(".decoy"), noinline, used)) static void decoy(void) { PORTB |= _BV(PB0); }
__attribute__((section(".hook"), noinline)) static void on_tick(void) { PORTB |= _BV(PB1); }

ISR(TIMER1_COMPA_vect) {
  if (hook) hook();
}
ISR(TIMER2_COMPA_vect) { pin_low(beep_pin); }
ISR(ADC_vect) { ADMUX = _BV(REFS0) | 3; }  // автозапуск: следующий канал — A3, ADCSRB не пишется

__attribute__((noinline)) static void start_beep(void) { beep_pin = 9; }
__attribute__((noinline)) static void stop_beep(void) { beep_on = 0; }

int main(void) {
  hook = on_tick;
  start_beep();
  stop_beep();
  TIMSK1 = _BV(OCIE1A);
  TIMSK2 = _BV(OCIE2A);
  ADMUX = _BV(REFS0) | 1;
  ADCSRA = _BV(ADEN) | _BV(ADATE) | _BV(ADSC) | _BV(ADIE) | 7;
  sei();
  for (;;) {}
}
