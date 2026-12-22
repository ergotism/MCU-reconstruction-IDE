// Источник фикстуры pin_table.asm: пины выбираются по таблицам во flash, как в ядре Arduino.
// Сборка: avr-g++ -mmcu=atmega328p -DF_CPU=16000000UL -Os pin_table.cpp
#include <avr/interrupt.h>
#include <avr/io.h>
#include <avr/pgmspace.h>
#include <util/delay.h>

// Номера пинов Arduino Nano: 0..7 — PD, 8..13 — PB, 14..19 — PC.
const uint8_t pin_port[20] PROGMEM = {2, 2, 2, 2, 2, 2, 2, 2, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1};
const uint8_t pin_mask[20] PROGMEM = {1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 1, 2, 4, 8, 16, 32};
const uint8_t port_base[3] PROGMEM = {0x23, 0x26, 0x29};  // PINB, PINC, PIND; DDRx и PORTx следом

volatile uint8_t beep_pin = 255;  // как tone(): номер пина для прерывания, 255 — не назначен
volatile uint8_t *blink_port;     // как SoftwareSerial: адрес порта и маска в переменных
uint8_t blink_mask;

__attribute__((noinline)) static volatile uint8_t *base_of(uint8_t pin) {
  return (volatile uint8_t *)(uint16_t)pgm_read_byte(&port_base[pgm_read_byte(&pin_port[pin])]);
}

__attribute__((noinline)) void pin_mode(uint8_t pin, uint8_t mode) {  // 1 — выход, 2 — вход с подтяжкой
  uint8_t mask = pgm_read_byte(&pin_mask[pin]);
  volatile uint8_t *base = base_of(pin);
  if (mode == 1) {
    base[1] |= mask;
  } else {
    base[1] &= ~mask;
    if (mode == 2) base[2] |= mask;
  }
}

__attribute__((noinline)) void pin_write(uint8_t pin, uint8_t value) {
  uint8_t mask = pgm_read_byte(&pin_mask[pin]);
  volatile uint8_t *base = base_of(pin);
  if (value) base[2] |= mask;
  else base[2] &= ~mask;
}

__attribute__((noinline)) uint8_t pin_read(uint8_t pin) {
  return (*base_of(pin) & pgm_read_byte(&pin_mask[pin])) != 0;
}

ISR(TIMER2_COMPA_vect) {
  uint8_t pin = beep_pin;
  if (pin != 255) pin_write(pin, !pin_read(pin));
  *blink_port ^= blink_mask;
}

int main() {
  pin_mode(13, 1);
  pin_mode(2, 2);
  pin_mode(9, 1);
  pin_mode(7, 1);
  blink_mask = pgm_read_byte(&pin_mask[7]);
  blink_port = base_of(7) + 2;
  beep_pin = 9;
  DDRB |= _BV(0);       // D8 напрямую
  UCSR0B = _BV(TXEN0);  // D1 — передатчик UART
  TCCR2A = _BV(WGM21);
  OCR2A = 249;
  TIMSK2 = _BV(OCIE2A);
  TCCR2B = _BV(CS22);
  sei();
  for (;;) {
    pin_write(13, pin_read(2));
    PINB = _BV(0);  // переключение D8
    ADMUX = _BV(REFS0) | 3;
    ADCSRA = _BV(ADEN) | _BV(ADSC);
    while (ADCSRA & _BV(ADSC)) {}
    pin_write(ADCL & 7, 1);  // номер пина известен только во время работы
    _delay_ms(10);
  }
}
