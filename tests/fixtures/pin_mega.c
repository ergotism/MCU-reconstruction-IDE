// Источник фикстуры pin_mega.asm: выводы Arduino Mega вне портов ATmega328P и switch через eijmp.
// Сборка: avr-gcc -mmcu=atmega2560 -DF_CPU=16000000UL -Os pin_mega.c
#include <avr/interrupt.h>
#include <avr/io.h>

static volatile uint8_t sink;

ISR(INT4_vect) { PORTH ^= _BV(PH3); }  // D6 по фронту на D2
ISR(PCINT2_vect) { sink = 1; }         // изменения на A9

int main(void) {
  DDRD |= _BV(PD7);                    // D38
  DDRH |= _BV(PH3);                    // D6
  DDRL |= _BV(PL3);                    // D46
  UCSR3B = _BV(RXEN3) | _BV(TXEN3);    // Serial3: D15 и D14
  TCCR5A = _BV(COM5A1) | _BV(WGM50);   // ШИМ на D46
  OCR5A = 10;
  EICRB = _BV(ISC40);
  EIMSK = _BV(INT4);
  PCMSK2 = _BV(PCINT17);
  PCICR = _BV(PCIE2);
  ADMUX = _BV(REFS0) | 2;              // с MUX5 это канал 10 — вывод A10
  ADCSRB = _BV(MUX5);
  ADCSRA = _BV(ADEN) | _BV(ADSC) | 7;
  sei();
  for (;;) {
    while (!(UCSR3A & _BV(RXC3))) {}
    switch (UDR3) {                    // номер ветви неизвестен: __tablejump2__ и eijmp
      case 0: PORTD |= _BV(PD7); break;
      case 1: PORTD &= ~_BV(PD7); break;
      case 2: PORTL |= _BV(PL0); break;
      case 3: PORTL |= _BV(PL1); sink = 3; break;
      case 4: PORTJ |= _BV(PJ1); break;
      case 5: PORTE |= _BV(PE3); break;
      case 6: PORTG |= _BV(PG5); break;
    }
  }
}
