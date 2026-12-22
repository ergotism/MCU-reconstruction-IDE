// ==== Пины прошивки: статический анализ машинного кода, без AI ====
// МК atmega328p, плата nano_new.
// Найдено без запуска прошивки: пин может использоваться только при некотором условии.
//
// Выходы (управляются):
//   D13 / LED_BUILTIN (PB5): OUTPUT, пишется HIGH и LOW
//       режим: 0x0372 sub_02ba
//       запись: 0x037C sub_02ba → sub_00e0; 0x0386 sub_02ba → sub_00e0
//
// Входы (читаются):
//   не найдены
//
// Не определено статически: ничего.
// ==== конец списка пинов ====

// C++, сгенерированный из IR: статический перевод инструкция-в-инструкцию.
// Это НЕ исходный код прошивки: регистры, флаги, стек и SRAM эмулируются в массивах.
// MCU atmega328p · reset 0x00B8 · прерывания: TIMER0_OVF
// Поведение не проверено: соберите и сравните с оригиналом (PICSimLab).
// Длительности, заданные счётом тактов (кроме простых циклов задержки), не сохраняются.
// Обращение вне отображённой памяти останавливает МК: адрес в fw::trap_address.
#include <avr/io.h>
#include <avr/interrupt.h>
#include <avr/pgmspace.h>
#include <stdint.h>

static_assert(RAMEND == 0x08FF, "Код сгенерирован для atmega328p");

namespace fw {

constexpr uint16_t kRamStart = 0x0100;
constexpr uint16_t kDataSize = 0x0400;
constexpr uint16_t kStackSize = 0x0100;
constexpr uint16_t kStackBase = 0x0800;

// volatile здесь не нужен, если прерывания сохраняют свои регистры (проверяет генератор):
// тогда компилятор может держать значения в настоящих регистрах, а в циклах их
// заново читает из памяти благодаря loop_sync().
static uint8_t r[32];
static uint8_t sr;                     // флаги прошивки (без бита I)
static volatile uint16_t vsp;                 // указатель стека прошивки
static volatile uint8_t g_data[kDataSize];    // начало SRAM прошивки
static volatile uint8_t g_stack[kStackSize];  // стек прошивки (верх SRAM)
static volatile uint16_t trap_address;        // где произошла явная остановка

#define FW_INLINE static inline __attribute__((always_inline, unused))
#define FW_NOINLINE static __attribute__((noinline, unused))

FW_INLINE void loop_sync() { __asm__ __volatile__("" ::: "memory"); }

// Явная остановка: обращение вне отображённой памяти или неожиданный возврат.
FW_NOINLINE __attribute__((noreturn)) void trap(uint16_t at) {
  cli();
  trap_address = at;
  for (;;) __builtin_avr_nop();
}

FW_INLINE uint16_t pair(uint8_t lo) { return (uint16_t)(r[lo] | ((uint16_t)r[lo + 1] << 8)); }
FW_INLINE void set_pair(uint8_t lo, uint16_t v) {
  r[lo] = (uint8_t)v;
  r[lo + 1] = (uint8_t)(v >> 8);
}

// Запись указателя стека атомарна: обработчик прерывания тоже пользуется им.
FW_INLINE void vsp_set(uint16_t v) {
  const uint8_t s = SREG;
  cli();
  vsp = v;
  SREG = s;
}

FW_INLINE uint8_t sreg_get() { return (uint8_t)((sr & 0x7F) | (SREG & 0x80)); }
FW_INLINE void flags_from(uint8_t v, uint8_t live) {
  if (live) sr = (uint8_t)((sr & (uint8_t)~live) | (v & live));
}
FW_INLINE void set_i(uint8_t sreg) {
  if (sreg & 0x80) sei();
  else cli();
}
FW_INLINE void sreg_set(uint8_t v) {
  sr = (uint8_t)(v & 0x7F);
  set_i(v);
}

FW_NOINLINE uint8_t mem_read(uint16_t a, uint16_t at) {
  if (a < 0x20) return r[a];
  if (a < kRamStart) {
    if (a == 0x5D) return (uint8_t)vsp;
    if (a == 0x5E) return (uint8_t)(vsp >> 8);
    if (a == 0x5F) return sreg_get();
    return _SFR_MEM8(a);
  }
  if ((uint16_t)(a - kRamStart) < kDataSize) return g_data[a - kRamStart];
  if ((uint16_t)(a - kStackBase) < kStackSize) return g_stack[a - kStackBase];
  trap(at);
}

FW_NOINLINE void mem_write(uint16_t a, uint8_t v, uint16_t at) {
  if (a < 0x20) r[a] = v;
  else if (a == 0x5D) vsp_set((uint16_t)((vsp & 0xFF00) | v));
  else if (a == 0x5E) vsp_set((uint16_t)((vsp & 0x00FF) | ((uint16_t)v << 8)));
  else if (a == 0x5F) sreg_set(v);
  else if (a < kRamStart) _SFR_MEM8(a) = v;
  else if ((uint16_t)(a - kRamStart) < kDataSize) g_data[a - kRamStart] = v;
  else if ((uint16_t)(a - kStackBase) < kStackSize) g_stack[a - kStackBase] = v;
  else trap(at);
}

// PUSH/POP: сначала меняется SP, потом пишется ячейка — прерывание её не затрёт.
FW_NOINLINE void push8(uint8_t v, uint16_t at) {
  const uint16_t p = vsp;
  vsp_set((uint16_t)(p - 1));
  if ((uint16_t)(p - kStackBase) < kStackSize) g_stack[p - kStackBase] = v;
  else mem_write(p, v, at);
}
FW_NOINLINE uint8_t pop8(uint16_t at) {
  const uint16_t p = (uint16_t)(vsp + 1);
  const uint8_t v = (uint16_t)(p - kStackBase) < kStackSize ? g_stack[p - kStackBase] : mem_read(p, at);
  vsp_set(p);
  return v;
}
// Адрес возврата — словный, младший байт кладётся первым (как у CALL).
FW_NOINLINE void push16(uint16_t v, uint16_t at) {
  push8((uint8_t)v, at);
  push8((uint8_t)(v >> 8), at);
}
FW_NOINLINE uint16_t pop16(uint16_t at) {
  const uint8_t hi = pop8(at);
  const uint8_t lo = pop8(at);
  return (uint16_t)(((uint16_t)hi << 8) | lo);
}

// Переход на адрес 0 (программный перезапуск).
FW_NOINLINE __attribute__((noreturn)) void restart() {
  ((void (*)(void))0)();
  __builtin_unreachable();
}

// Двухоперандные операции без входного переноса.
#define FW_BINARY(name, op)                                                        \
  FW_INLINE uint8_t name(uint8_t a, uint8_t b, uint8_t live) {                     \
    uint8_t s;                                                                     \
    __asm__ volatile(op " %0, %2\n\tin %1, __SREG__" : "+r"(a), "=r"(s) : "r"(b)); \
    flags_from(s, live);                                                           \
    return a;                                                                      \
  }
FW_BINARY(do_add, "add")
FW_BINARY(do_sub, "sub")
FW_BINARY(do_and, "and")
FW_BINARY(do_or, "or")
FW_BINARY(do_eor, "eor")
FW_INLINE void do_cp(uint8_t a, uint8_t b, uint8_t live) { do_sub(a, b, live); }

// ADC: входной перенос — бит 0 sr, его выдвигает в C команда LSR.
FW_INLINE uint8_t do_adc(uint8_t a, uint8_t b, uint8_t live) {
  uint8_t s = sr;
  __asm__ volatile("lsr %1\n\tadc %0, %2\n\tin %1, __SREG__" : "+r"(a), "+&r"(s) : "r"(b));
  flags_from(s, live);
  return a;
}
// SBC/CPC: нужны и C, и Z (цепочка Z); бит I настоящего SREG сохраняется через T.
FW_INLINE uint8_t do_sbc(uint8_t a, uint8_t b, uint8_t live) {
  uint8_t s = sr;
  __asm__ volatile(
      "in __tmp_reg__, __SREG__\n\tbst __tmp_reg__, 7\n\tbld %1, 7\n\t"
      "out __SREG__, %1\n\tsbc %0, %2\n\tin %1, __SREG__"
      : "+r"(a), "+&r"(s) : "r"(b));
  flags_from(s, live);
  return a;
}
FW_INLINE void do_cpc(uint8_t a, uint8_t b, uint8_t live) { do_sbc(a, b, live); }

#define FW_UNARY(name, op)                                                 \
  FW_INLINE uint8_t name(uint8_t a, uint8_t live) {                        \
    uint8_t s;                                                             \
    __asm__ volatile(op " %0\n\tin %1, __SREG__" : "+r"(a), "=r"(s));       \
    flags_from(s, live);                                                   \
    return a;                                                              \
  }
FW_UNARY(do_com, "com")
FW_UNARY(do_neg, "neg")
FW_UNARY(do_inc, "inc")
FW_UNARY(do_dec, "dec")
FW_UNARY(do_lsr, "lsr")
FW_UNARY(do_asr, "asr")
FW_INLINE uint8_t do_ror(uint8_t a, uint8_t live) {
  uint8_t s = sr;
  __asm__ volatile("lsr %1\n\tror %0\n\tin %1, __SREG__" : "+r"(a), "+r"(s));
  flags_from(s, live);
  return a;
}

template <uint8_t K> FW_INLINE uint16_t do_adiw(uint16_t a, uint8_t live) {
  uint8_t s;
  __asm__ volatile("adiw %0, %2\n\tin %1, __SREG__" : "+w"(a), "=r"(s) : "I"(K));
  flags_from(s, live);
  return a;
}
template <uint8_t K> FW_INLINE uint16_t do_sbiw(uint16_t a, uint8_t live) {
  uint8_t s;
  __asm__ volatile("sbiw %0, %2\n\tin %1, __SREG__" : "+w"(a), "=r"(s) : "I"(K));
  flags_from(s, live);
  return a;
}

// Результат умножения — в r1:r0 прошивки; настоящий __zero_reg__ восстанавливается.
#define FW_MUL(name, op, constraint)                                                 \
  FW_INLINE void name(uint8_t a, uint8_t b, uint8_t live) {                          \
    uint16_t res;                                                                    \
    uint8_t s;                                                                       \
    __asm__ volatile(op " %2, %3\n\tin %1, __SREG__\n\tmovw %0, r0\n\tclr __zero_reg__" \
                     : "=r"(res), "=r"(s) : constraint(a), constraint(b));           \
    set_pair(0, res);                                                                \
    flags_from(s, live);                                                             \
  }
FW_MUL(do_mul, "mul", "r")
FW_MUL(do_muls, "muls", "d")
FW_MUL(do_mulsu, "mulsu", "a")
FW_MUL(do_fmul, "fmul", "a")
FW_MUL(do_fmuls, "fmuls", "a")
FW_MUL(do_fmulsu, "fmulsu", "a")

// Байты исходной прошивки, читаемые через lpm (таблицы PROGMEM, начальные значения .data).
static const uint8_t flash_0068[] PROGMEM = {
  0x00, 0x00, 0x00, 0x00, 0x24, 0x00, 0x27, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x25, 0x00,
  0x28, 0x00, 0x2B, 0x00, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x02, 0x02, 0x02, 0x02,
  0x02, 0x02, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
  0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x00, 0x00, 0x00, 0x08,
  0x00, 0x02, 0x01, 0x00, 0x00, 0x03, 0x04, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
FW_NOINLINE uint8_t fw_lpm(uint16_t a, uint16_t at) {
  if ((uint16_t)(a - 0x0068) < 0x0050) return pgm_read_byte(&flash_0068[(uint16_t)(a - 0x0068)]);
  trap(at);
}

static uint16_t fn_reset_handler();
static uint16_t fn_sub_00e0();
static uint16_t fn_sub_0170();
static uint16_t fn_sub_01ba();
static uint16_t fn_ISR_TIMER0_OVF();
static uint16_t fn_sub_02ba();

// reset_handler @ 0x00B8
static uint16_t fn_reset_handler() {
  r[1] = do_eor(r[1], r[1], 0x00);  // 00B8: eor r1, r1
  sreg_set(r[1]);  // 00BA: out 0x3f, r1  (SREG)
  r[28] = 0xFF;  // 00BC: ldi r28, 0xFF
  r[29] = 0x08;  // 00BE: ldi r29, 0x08
  vsp_set((uint16_t)((vsp & 0x00FF) | ((uint16_t)r[29] << 8)));  // 00C0: out 0x3e, r29  (SPH)
  vsp_set((uint16_t)((vsp & 0xFF00) | r[28]));  // 00C2: out 0x3d, r28  (SPL)
  r[18] = 0x01;  // 00C4: ldi r18, 0x01
  r[26] = 0x00;  // 00C6: ldi r26, 0x00
  r[27] = 0x01;  // 00C8: ldi r27, 0x01
  goto L_00CE;  // 00CA: rjmp loc_00ce
L_00CC:
  { const uint16_t p = pair(26); mem_write(p, r[1], 0x00CC); set_pair(26, p + 1); }  // 00CC: st X+, r1
L_00CE:
  do_cp(r[26], 0x09, 0x03);  // 00CE: cpi r26, 0x09
  do_cpc(r[27], r[18], 0x3F);  // 00D0: cpc r27, r18
  loop_sync();
  if (!(sr & 0x02)) goto L_00CC;  // 00D2: brne loc_00cc
  push16(0x006C, 0x00D4);  // 00D4: call sub_02ba
  if (fn_sub_02ba() != 0x006C) trap(0x00D4);
  trap(0x00D4);  // вызываемая функция не возвращается
}

// sub_00e0 @ 0x00E0, вызывается из: sub_02ba
static uint16_t fn_sub_00e0() {
  r[30] = 0xB1;  // 00E0: ldi r30, 0xB1
  r[31] = 0x00;  // 00E2: ldi r31, 0x00
  r[18] = fw_lpm(pair(30), 0x00E4);  // 00E4: lpm r18, Z
  r[30] = 0x9D;  // 00E6: ldi r30, 0x9D
  r[31] = 0x00;  // 00E8: ldi r31, 0x00
  r[25] = fw_lpm(pair(30), 0x00EA);  // 00EA: lpm r25, Z
  r[30] = 0x89;  // 00EC: ldi r30, 0x89
  r[31] = 0x00;  // 00EE: ldi r31, 0x00
  r[30] = fw_lpm(pair(30), 0x00F0);  // 00F0: lpm r30, Z
  r[30] = do_and(r[30], r[30], 0x1E);  // 00F2: and r30, r30
  if (sr & 0x02) goto L_0128;  // 00F4: breq loc_0128
  r[18] = do_and(r[18], r[18], 0x02);  // 00F6: and r18, r18
  if (sr & 0x02) goto L_0108;  // 00F8: breq loc_0108
  do_cp(r[18], 0x03, 0x03);  // 00FA: cpi r18, 0x03
  if (sr & 0x02) goto L_013E;  // 00FC: breq loc_013e
  if (!(sr & 0x01)) goto L_012A;  // 00FE: brcc loc_012a
  do_cp(r[18], 0x01, 0x02);  // 0100: cpi r18, 0x01
  if (sr & 0x02) goto L_014A;  // 0102: breq loc_014a
  do_cp(r[18], 0x02, 0x02);  // 0104: cpi r18, 0x02
  if (sr & 0x02) goto L_0152;  // 0106: breq loc_0152
L_0108:
  r[31] = 0x00;  // 0108: ldi r31, 0x00
  r[30] = do_add(r[30], r[30], 0x01);  // 010A: add r30, r30
  r[31] = do_adc(r[31], r[31], 0x00);  // 010C: adc r31, r31
  r[30] = do_sub(r[30], 0x8E, 0x03);  // 010E: subi r30, 0x8E
  r[31] = do_sbc(r[31], 0xFF, 0x3F);  // 0110: sbci r31, 0xFF
  { const uint16_t p = pair(30); r[26] = fw_lpm(p, 0x0112); set_pair(30, p + 1); }  // 0112: lpm r26, Z+
  r[27] = fw_lpm(pair(30), 0x0114);  // 0114: lpm r27, Z
  r[18] = sreg_get();  // 0116: in r18, 0x3f  (SREG)
  cli();  // 0118: cli
  r[30] = mem_read(pair(26), 0x011A);  // 011A: ld r30, X
  if (r[24] == r[1]) goto L_0120;  // 011C: cpse r24, r1
  goto L_016C;  // 011E: rjmp loc_016c
L_0120:
  r[25] = do_com(r[25], 0x00);  // 0120: com r25
  r[25] = do_and(r[25], r[30], 0x00);  // 0122: and r25, r30
L_0124:
  mem_write(pair(26), r[25], 0x0124);  // 0124: st X, r25
  sreg_set(r[18]);  // 0126: out 0x3f, r18  (SREG)
L_0128:
  return pop16(0x0128);  // 0128: ret
L_012A:
  do_cp(r[18], 0x07, 0x02);  // 012A: cpi r18, 0x07
  if (sr & 0x02) goto L_0158;  // 012C: breq loc_0158
  do_cp(r[18], 0x08, 0x02);  // 012E: cpi r18, 0x08
  if (sr & 0x02) goto L_0164;  // 0130: breq loc_0164
  do_cp(r[18], 0x04, 0x02);  // 0132: cpi r18, 0x04
  loop_sync();
  if (!(sr & 0x02)) goto L_0108;  // 0134: brne loc_0108
  r[18] = _SFR_MEM8(0x80);  // 0136: lds r18, 0x0080  (TCCR1A)
  r[18] = do_and(r[18], 0xDF, 0x00);  // 013A: andi r18, 0xDF
  goto L_0144;  // 013C: rjmp loc_0144
L_013E:
  r[18] = _SFR_MEM8(0x80);  // 013E: lds r18, 0x0080  (TCCR1A)
  r[18] = do_and(r[18], 0x7F, 0x00);  // 0142: andi r18, 0x7F
L_0144:
  _SFR_MEM8(0x80) = r[18];  // 0144: sts 0x0080, r18  (TCCR1A)
  loop_sync();
  goto L_0108;  // 0148: rjmp loc_0108
L_014A:
  r[18] = _SFR_IO8(0x24);  // 014A: in r18, 0x24  (TCCR0A)
  r[18] = do_and(r[18], 0x7F, 0x00);  // 014C: andi r18, 0x7F
L_014E:
  _SFR_IO8(0x24) = r[18];  // 014E: out 0x24, r18  (TCCR0A)
  loop_sync();
  goto L_0108;  // 0150: rjmp loc_0108
L_0152:
  r[18] = _SFR_IO8(0x24);  // 0152: in r18, 0x24  (TCCR0A)
  r[18] = do_and(r[18], 0xDF, 0x00);  // 0154: andi r18, 0xDF
  loop_sync();
  goto L_014E;  // 0156: rjmp loc_014e
L_0158:
  r[18] = _SFR_MEM8(0xB0);  // 0158: lds r18, 0x00B0  (TCCR2A)
  r[18] = do_and(r[18], 0x7F, 0x00);  // 015C: andi r18, 0x7F
L_015E:
  _SFR_MEM8(0xB0) = r[18];  // 015E: sts 0x00B0, r18  (TCCR2A)
  loop_sync();
  goto L_0108;  // 0162: rjmp loc_0108
L_0164:
  r[18] = _SFR_MEM8(0xB0);  // 0164: lds r18, 0x00B0  (TCCR2A)
  r[18] = do_and(r[18], 0xDF, 0x00);  // 0168: andi r18, 0xDF
  loop_sync();
  goto L_015E;  // 016A: rjmp loc_015e
L_016C:
  r[25] = do_or(r[25], r[30], 0x00);  // 016C: or r25, r30
  loop_sync();
  goto L_0124;  // 016E: rjmp loc_0124
}

// sub_0170 @ 0x0170, вызывается из: sub_01ba
static uint16_t fn_sub_0170() {
  r[19] = sreg_get();  // 0170: in r19, 0x3f  (SREG)
  cli();  // 0172: cli
  r[24] = g_data[0x0005];  // 0174: lds r24, 0x0105
  r[25] = g_data[0x0006];  // 0178: lds r25, 0x0106
  r[26] = g_data[0x0007];  // 017C: lds r26, 0x0107
  r[27] = g_data[0x0008];  // 0180: lds r27, 0x0108
  r[18] = _SFR_IO8(0x26);  // 0184: in r18, 0x26  (TCNT0)
  if (_SFR_IO8(0x15) & _BV(0)) goto L_018A;  // 0186: sbis 0x15, 0  (TIFR0)
  goto L_0194;  // 0188: rjmp loc_0194
L_018A:
  do_cp(r[18], 0xFF, 0x02);  // 018A: cpi r18, 0xFF
  if (sr & 0x02) goto L_0194;  // 018C: breq loc_0194
  set_pair(24, do_adiw<1>(pair(24), 0x01));  // 018E: adiw r24, 0x01
  r[26] = do_adc(r[26], r[1], 0x01);  // 0190: adc r26, r1
  r[27] = do_adc(r[27], r[1], 0x00);  // 0192: adc r27, r1
L_0194:
  sreg_set(r[19]);  // 0194: out 0x3f, r19  (SREG)
  r[27] = r[26];  // 0196: mov r27, r26
  r[26] = r[25];  // 0198: mov r26, r25
  r[25] = r[24];  // 019A: mov r25, r24
  r[24] = do_eor(r[24], r[24], 0x00);  // 019C: eor r24, r24
  set_pair(22, pair(24));  // 019E: movw r22, r24
  set_pair(24, pair(26));  // 01A0: movw r24, r26
  r[22] = do_add(r[22], r[18], 0x01);  // 01A2: add r22, r18
  r[23] = do_adc(r[23], r[1], 0x01);  // 01A4: adc r23, r1
  r[24] = do_adc(r[24], r[1], 0x01);  // 01A6: adc r24, r1
  r[25] = do_adc(r[25], r[1], 0x00);  // 01A8: adc r25, r1
  r[20] = 0x02;  // 01AA: ldi r20, 0x02
L_01AC:
  r[22] = do_add(r[22], r[22], 0x01);  // 01AC: add r22, r22
  r[23] = do_adc(r[23], r[23], 0x01);  // 01AE: adc r23, r23
  r[24] = do_adc(r[24], r[24], 0x01);  // 01B0: adc r24, r24
  r[25] = do_adc(r[25], r[25], 0x21);  // 01B2: adc r25, r25
  r[20] = do_dec(r[20], 0x1E);  // 01B4: dec r20
  loop_sync();
  if (!(sr & 0x02)) goto L_01AC;  // 01B6: brne loc_01ac
  return pop16(0x01B8);  // 01B8: ret
}

// sub_01ba @ 0x01BA, вызывается из: sub_02ba
static uint16_t fn_sub_01ba() {
  push8(r[8], 0x01BA);  // 01BA: push r8
  push8(r[9], 0x01BC);  // 01BC: push r9
  push8(r[10], 0x01BE);  // 01BE: push r10
  push8(r[11], 0x01C0);  // 01C0: push r11
  push8(r[12], 0x01C2);  // 01C2: push r12
  push8(r[13], 0x01C4);  // 01C4: push r13
  push8(r[14], 0x01C6);  // 01C6: push r14
  push8(r[15], 0x01C8);  // 01C8: push r15
  push16(0x00E7, 0x01CA);  // 01CA: call sub_0170
  if (fn_sub_0170() != 0x00E7) trap(0x01CA);
  set_pair(8, pair(22));  // 01CE: movw r8, r22
  set_pair(10, pair(24));  // 01D0: movw r10, r24
  r[24] = 0xE8;  // 01D2: ldi r24, 0xE8
  r[12] = r[24];  // 01D4: mov r12, r24
  r[24] = 0x03;  // 01D6: ldi r24, 0x03
  r[13] = r[24];  // 01D8: mov r13, r24
  r[14] = r[1];  // 01DA: mov r14, r1
  r[15] = r[1];  // 01DC: mov r15, r1
L_01DE:
  push16(0x00F1, 0x01DE);  // 01DE: call sub_0170
  if (fn_sub_0170() != 0x00F1) trap(0x01DE);
  r[22] = do_sub(r[22], r[8], 0x03);  // 01E2: sub r22, r8
  r[23] = do_sbc(r[23], r[9], 0x03);  // 01E4: sbc r23, r9
  r[24] = do_sbc(r[24], r[10], 0x03);  // 01E6: sbc r24, r10
  r[25] = do_sbc(r[25], r[11], 0x00);  // 01E8: sbc r25, r11
  do_cp(r[22], 0xE8, 0x03);  // 01EA: cpi r22, 0xE8
  r[23] = do_sbc(r[23], 0x03, 0x03);  // 01EC: sbci r23, 0x03
  do_cpc(r[24], r[1], 0x03);  // 01EE: cpc r24, r1
  do_cpc(r[25], r[1], 0x3F);  // 01F0: cpc r25, r1
  loop_sync();
  if (sr & 0x01) goto L_01DE;  // 01F2: brcs loc_01de
  r[18] = 0x01;  // 01F4: ldi r18, 0x01
  r[12] = do_sub(r[12], r[18], 0x03);  // 01F6: sub r12, r18
  r[13] = do_sbc(r[13], r[1], 0x03);  // 01F8: sbc r13, r1
  r[14] = do_sbc(r[14], r[1], 0x03);  // 01FA: sbc r14, r1
  r[15] = do_sbc(r[15], r[1], 0x00);  // 01FC: sbc r15, r1
  r[24] = 0xE8;  // 01FE: ldi r24, 0xE8
  r[8] = do_add(r[8], r[24], 0x01);  // 0200: add r8, r24
  r[24] = 0x03;  // 0202: ldi r24, 0x03
  r[9] = do_adc(r[9], r[24], 0x01);  // 0204: adc r9, r24
  r[10] = do_adc(r[10], r[1], 0x01);  // 0206: adc r10, r1
  r[11] = do_adc(r[11], r[1], 0x00);  // 0208: adc r11, r1
  do_cp(r[12], r[1], 0x03);  // 020A: cp r12, r1
  do_cpc(r[13], r[1], 0x03);  // 020C: cpc r13, r1
  do_cpc(r[14], r[1], 0x03);  // 020E: cpc r14, r1
  do_cpc(r[15], r[1], 0x3F);  // 0210: cpc r15, r1
  loop_sync();
  if (!(sr & 0x02)) goto L_01DE;  // 0212: brne loc_01de
  r[15] = pop8(0x0214);  // 0214: pop r15
  r[14] = pop8(0x0216);  // 0216: pop r14
  r[13] = pop8(0x0218);  // 0218: pop r13
  r[12] = pop8(0x021A);  // 021A: pop r12
  r[11] = pop8(0x021C);  // 021C: pop r11
  r[10] = pop8(0x021E);  // 021E: pop r10
  r[9] = pop8(0x0220);  // 0220: pop r9
  r[8] = pop8(0x0222);  // 0222: pop r8
  return pop16(0x0224);  // 0224: ret
}

// ISR_TIMER0_OVF @ 0x0226
static uint16_t fn_ISR_TIMER0_OVF() {
  push8(r[1], 0x0226);  // 0226: push r1
  push8(r[0], 0x0228);  // 0228: push r0
  r[0] = sreg_get();  // 022A: in r0, 0x3f  (SREG)
  push8(r[0], 0x022C);  // 022C: push r0
  r[1] = do_eor(r[1], r[1], 0x00);  // 022E: eor r1, r1
  push8(r[18], 0x0230);  // 0230: push r18
  push8(r[19], 0x0232);  // 0232: push r19
  push8(r[24], 0x0234);  // 0234: push r24
  push8(r[25], 0x0236);  // 0236: push r25
  push8(r[26], 0x0238);  // 0238: push r26
  push8(r[27], 0x023A);  // 023A: push r27
  r[24] = g_data[0x0001];  // 023C: lds r24, 0x0101
  r[25] = g_data[0x0002];  // 0240: lds r25, 0x0102
  r[26] = g_data[0x0003];  // 0244: lds r26, 0x0103
  r[27] = g_data[0x0004];  // 0248: lds r27, 0x0104
  r[19] = g_data[0x0000];  // 024C: lds r19, 0x0100
  r[18] = 0x03;  // 0250: ldi r18, 0x03
  r[18] = do_add(r[18], r[19], 0x00);  // 0252: add r18, r19
  do_cp(r[18], 0x7D, 0x01);  // 0254: cpi r18, 0x7D
  if (!(sr & 0x01)) goto L_02AE;  // 0256: brcc loc_02ae
  set_pair(24, do_adiw<1>(pair(24), 0x01));  // 0258: adiw r24, 0x01
  r[26] = do_adc(r[26], r[1], 0x01);  // 025A: adc r26, r1
  r[27] = do_adc(r[27], r[1], 0x00);  // 025C: adc r27, r1
L_025E:
  g_data[0x0000] = r[18];  // 025E: sts 0x0100, r18
  g_data[0x0001] = r[24];  // 0262: sts 0x0101, r24
  g_data[0x0002] = r[25];  // 0266: sts 0x0102, r25
  g_data[0x0003] = r[26];  // 026A: sts 0x0103, r26
  g_data[0x0004] = r[27];  // 026E: sts 0x0104, r27
  r[24] = g_data[0x0005];  // 0272: lds r24, 0x0105
  r[25] = g_data[0x0006];  // 0276: lds r25, 0x0106
  r[26] = g_data[0x0007];  // 027A: lds r26, 0x0107
  r[27] = g_data[0x0008];  // 027E: lds r27, 0x0108
  set_pair(24, do_adiw<1>(pair(24), 0x01));  // 0282: adiw r24, 0x01
  r[26] = do_adc(r[26], r[1], 0x01);  // 0284: adc r26, r1
  r[27] = do_adc(r[27], r[1], 0x00);  // 0286: adc r27, r1
  g_data[0x0005] = r[24];  // 0288: sts 0x0105, r24
  g_data[0x0006] = r[25];  // 028C: sts 0x0106, r25
  g_data[0x0007] = r[26];  // 0290: sts 0x0107, r26
  g_data[0x0008] = r[27];  // 0294: sts 0x0108, r27
  r[27] = pop8(0x0298);  // 0298: pop r27
  r[26] = pop8(0x029A);  // 029A: pop r26
  r[25] = pop8(0x029C);  // 029C: pop r25
  r[24] = pop8(0x029E);  // 029E: pop r24
  r[19] = pop8(0x02A0);  // 02A0: pop r19
  r[18] = pop8(0x02A2);  // 02A2: pop r18
  r[0] = pop8(0x02A4);  // 02A4: pop r0
  sreg_set(r[0]);  // 02A6: out 0x3f, r0  (SREG)
  r[0] = pop8(0x02A8);  // 02A8: pop r0
  r[1] = pop8(0x02AA);  // 02AA: pop r1
  vsp_set((uint16_t)(vsp + 2));  // 02AC: reti
  return 0;
L_02AE:
  r[18] = 0x86;  // 02AE: ldi r18, 0x86
  r[18] = do_add(r[18], r[19], 0x00);  // 02B0: add r18, r19
  set_pair(24, do_adiw<2>(pair(24), 0x01));  // 02B2: adiw r24, 0x02
  r[26] = do_adc(r[26], r[1], 0x01);  // 02B4: adc r26, r1
  r[27] = do_adc(r[27], r[1], 0x00);  // 02B6: adc r27, r1
  loop_sync();
  goto L_025E;  // 02B8: rjmp loc_025e
}

// sub_02ba @ 0x02BA, вызывается из: reset_handler
static uint16_t fn_sub_02ba() {
  sei();  // 02BA: sei
  r[24] = _SFR_IO8(0x24);  // 02BC: in r24, 0x24  (TCCR0A)
  r[24] = do_or(r[24], 0x02, 0x00);  // 02BE: ori r24, 0x02
  _SFR_IO8(0x24) = r[24];  // 02C0: out 0x24, r24  (TCCR0A)
  r[24] = _SFR_IO8(0x24);  // 02C2: in r24, 0x24  (TCCR0A)
  r[24] = do_or(r[24], 0x01, 0x00);  // 02C4: ori r24, 0x01
  _SFR_IO8(0x24) = r[24];  // 02C6: out 0x24, r24  (TCCR0A)
  r[24] = _SFR_IO8(0x25);  // 02C8: in r24, 0x25  (TCCR0B)
  r[24] = do_or(r[24], 0x02, 0x00);  // 02CA: ori r24, 0x02
  _SFR_IO8(0x25) = r[24];  // 02CC: out 0x25, r24  (TCCR0B)
  r[24] = _SFR_IO8(0x25);  // 02CE: in r24, 0x25  (TCCR0B)
  r[24] = do_or(r[24], 0x01, 0x00);  // 02D0: ori r24, 0x01
  _SFR_IO8(0x25) = r[24];  // 02D2: out 0x25, r24  (TCCR0B)
  r[24] = _SFR_MEM8(0x6E);  // 02D4: lds r24, 0x006E  (TIMSK0)
  r[24] = do_or(r[24], 0x01, 0x00);  // 02D8: ori r24, 0x01
  _SFR_MEM8(0x6E) = r[24];  // 02DA: sts 0x006E, r24  (TIMSK0)
  _SFR_MEM8(0x81) = r[1];  // 02DE: sts 0x0081, r1  (TCCR1B)
  r[24] = _SFR_MEM8(0x81);  // 02E2: lds r24, 0x0081  (TCCR1B)
  r[24] = do_or(r[24], 0x02, 0x00);  // 02E6: ori r24, 0x02
  _SFR_MEM8(0x81) = r[24];  // 02E8: sts 0x0081, r24  (TCCR1B)
  r[24] = _SFR_MEM8(0x81);  // 02EC: lds r24, 0x0081  (TCCR1B)
  r[24] = do_or(r[24], 0x01, 0x00);  // 02F0: ori r24, 0x01
  _SFR_MEM8(0x81) = r[24];  // 02F2: sts 0x0081, r24  (TCCR1B)
  r[24] = _SFR_MEM8(0x80);  // 02F6: lds r24, 0x0080  (TCCR1A)
  r[24] = do_or(r[24], 0x01, 0x00);  // 02FA: ori r24, 0x01
  _SFR_MEM8(0x80) = r[24];  // 02FC: sts 0x0080, r24  (TCCR1A)
  r[24] = _SFR_MEM8(0xB1);  // 0300: lds r24, 0x00B1  (TCCR2B)
  r[24] = do_or(r[24], 0x04, 0x00);  // 0304: ori r24, 0x04
  _SFR_MEM8(0xB1) = r[24];  // 0306: sts 0x00B1, r24  (TCCR2B)
  r[24] = _SFR_MEM8(0xB0);  // 030A: lds r24, 0x00B0  (TCCR2A)
  r[24] = do_or(r[24], 0x01, 0x00);  // 030E: ori r24, 0x01
  _SFR_MEM8(0xB0) = r[24];  // 0310: sts 0x00B0, r24  (TCCR2A)
  r[24] = _SFR_MEM8(0x7A);  // 0314: lds r24, 0x007A  (ADCSRA)
  r[24] = do_or(r[24], 0x04, 0x00);  // 0318: ori r24, 0x04
  _SFR_MEM8(0x7A) = r[24];  // 031A: sts 0x007A, r24  (ADCSRA)
  r[24] = _SFR_MEM8(0x7A);  // 031E: lds r24, 0x007A  (ADCSRA)
  r[24] = do_or(r[24], 0x02, 0x00);  // 0322: ori r24, 0x02
  _SFR_MEM8(0x7A) = r[24];  // 0324: sts 0x007A, r24  (ADCSRA)
  r[24] = _SFR_MEM8(0x7A);  // 0328: lds r24, 0x007A  (ADCSRA)
  r[24] = do_or(r[24], 0x01, 0x00);  // 032C: ori r24, 0x01
  _SFR_MEM8(0x7A) = r[24];  // 032E: sts 0x007A, r24  (ADCSRA)
  r[24] = _SFR_MEM8(0x7A);  // 0332: lds r24, 0x007A  (ADCSRA)
  r[24] = do_or(r[24], 0x80, 0x00);  // 0336: ori r24, 0x80
  _SFR_MEM8(0x7A) = r[24];  // 0338: sts 0x007A, r24  (ADCSRA)
  _SFR_MEM8(0xC1) = r[1];  // 033C: sts 0x00C1, r1  (UCSR0B)
  r[30] = 0x9D;  // 0340: ldi r30, 0x9D
  r[31] = 0x00;  // 0342: ldi r31, 0x00
  r[18] = fw_lpm(pair(30), 0x0344);  // 0344: lpm r18, Z
  r[30] = 0x89;  // 0346: ldi r30, 0x89
  r[31] = 0x00;  // 0348: ldi r31, 0x00
  r[24] = fw_lpm(pair(30), 0x034A);  // 034A: lpm r24, Z
  r[24] = do_and(r[24], r[24], 0x1E);  // 034C: and r24, r24
  if (sr & 0x02) goto L_0376;  // 034E: breq loc_0376
  r[25] = 0x00;  // 0350: ldi r25, 0x00
  r[24] = do_add(r[24], r[24], 0x01);  // 0352: add r24, r24
  r[25] = do_adc(r[25], r[25], 0x00);  // 0354: adc r25, r25
  set_pair(30, pair(24));  // 0356: movw r30, r24
  r[30] = do_sub(r[30], 0x98, 0x03);  // 0358: subi r30, 0x98
  r[31] = do_sbc(r[31], 0xFF, 0x00);  // 035A: sbci r31, 0xFF
  { const uint16_t p = pair(30); r[26] = fw_lpm(p, 0x035C); set_pair(30, p + 1); }  // 035C: lpm r26, Z+
  r[27] = fw_lpm(pair(30), 0x035E);  // 035E: lpm r27, Z
  set_pair(30, pair(24));  // 0360: movw r30, r24
  r[30] = do_sub(r[30], 0x8E, 0x03);  // 0362: subi r30, 0x8E
  r[31] = do_sbc(r[31], 0xFF, 0x3F);  // 0364: sbci r31, 0xFF
  { const uint16_t p = pair(30); r[24] = fw_lpm(p, 0x0366); set_pair(30, p + 1); }  // 0366: lpm r24, Z+
  r[25] = fw_lpm(pair(30), 0x0368);  // 0368: lpm r25, Z
  r[24] = sreg_get();  // 036A: in r24, 0x3f  (SREG)
  cli();  // 036C: cli
  r[30] = mem_read(pair(26), 0x036E);  // 036E: ld r30, X
  r[30] = do_or(r[30], r[18], 0x00);  // 0370: or r30, r18
  mem_write(pair(26), r[30], 0x0372);  // 0372: st X, r30
  sreg_set(r[24]);  // 0374: out 0x3f, r24  (SREG)
L_0376:
  r[28] = 0x00;  // 0376: ldi r28, 0x00
  r[29] = 0x00;  // 0378: ldi r29, 0x00
L_037A:
  r[24] = 0x01;  // 037A: ldi r24, 0x01
  push16(0x01C0, 0x037C);  // 037C: call sub_00e0
  if (fn_sub_00e0() != 0x01C0) trap(0x037C);
  push16(0x01C2, 0x0380);  // 0380: call sub_01ba
  if (fn_sub_01ba() != 0x01C2) trap(0x0380);
  r[24] = 0x00;  // 0384: ldi r24, 0x00
  push16(0x01C5, 0x0386);  // 0386: call sub_00e0
  if (fn_sub_00e0() != 0x01C5) trap(0x0386);
  push16(0x01C7, 0x038A);  // 038A: call sub_01ba
  if (fn_sub_01ba() != 0x01C7) trap(0x038A);
  set_pair(28, do_sbiw<0>(pair(28), 0x1F));  // 038E: sbiw r28, 0x00
  loop_sync();
  if (sr & 0x02) goto L_037A;  // 0390: breq loc_037a
  restart();  // 0392: call sub_0000
}

}  // namespace fw

ISR(__vector_16) {  // TIMER0_OVF
  fw::vsp_set((uint16_t)(fw::vsp - 2));  // место адреса прерванного кода
  (void)fw::fn_ISR_TIMER0_OVF();
}

int main() {
  fw::vsp = RAMEND;  // значение SP после аппаратного сброса
  (void)fw::fn_reset_handler();
  for (;;) {
  }
}
