"""Тексты C++-поддержки для кода, сгенерированного из IR (``ir_cpp_emitter``).

Флаги прошивки лежат в ``sr`` с теми же номерами битов, что и SREG (C=0x01,
Z=0x02, N=0x04, V=0x08, S=0x10, H=0x20, T=0x40); бит I берётся из настоящего
SREG. Арифметику выполняют те же инструкции AVR, поэтому флаги точны по построению.
Маска ``live`` — флаги, которые дальше читаются; остальные не обновляются.
"""

CORE_RUNTIME = r"""
// volatile здесь не нужен, если прерывания сохраняют свои регистры (проверяет генератор):
// тогда компилятор может держать значения в настоящих регистрах, а в циклах их
// заново читает из памяти благодаря loop_sync().
static FW_REG uint8_t r[32];
static FW_REG uint8_t sr;                     // флаги прошивки (без бита I)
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
  // Common SRAM writes first; the lower bound prevents unsigned I/O aliasing.
  if (a >= kRamStart && (uint16_t)(a - kRamStart) < kDataSize) g_data[a - kRamStart] = v;
  else if (a < 0x20) r[a] = v;
  else if (a == 0x5D) vsp_set((uint16_t)((vsp & 0xFF00) | v));
  else if (a == 0x5E) vsp_set((uint16_t)((vsp & 0x00FF) | ((uint16_t)v << 8)));
  else if (a == 0x5F) sreg_set(v);
  else if (a < kRamStart) _SFR_MEM8(a) = v;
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
"""

def _swap(text: str, old: str, new: str) -> str:
    assert old in text, old
    return text.replace(old, new)


def core_runtime(register_qualifier: str, far_flash: bool, wide_pc: bool) -> str:
    """Базовая поддержка под конкретный МК.

    ``far_flash`` — flash больше 64 КБ: адреса инструкций 32-битные, есть RAMPZ и ``elpm``.
    ``wide_pc`` — flash больше 128 КБ: адрес возврата 3 байта, есть EIND.
    Регистры RAMPZ и EIND эмулируются: настоящие нужны самой сгенерированной программе.
    """
    text = CORE_RUNTIME.replace("FW_REG ", register_qualifier)
    if far_flash:
        text = _swap(text, "uint16_t at", "uint32_t at")
        text = _swap(text, "static volatile uint16_t trap_address;        // где произошла явная остановка\n",
                     "static volatile uint32_t trap_address;        // где произошла явная остановка\n"
                     "static volatile uint8_t g_rampz;              // RAMPZ прошивки: банк 64 КБ для elpm\n")
        text = _swap(text, "  r[lo + 1] = (uint8_t)(v >> 8);\n}\n",
                     "  r[lo + 1] = (uint8_t)(v >> 8);\n}\n"
                     "FW_INLINE uint32_t far_z() { return ((uint32_t)g_rampz << 16) | pair(30); }\n"
                     "FW_INLINE void set_far_z(uint32_t v) {\n"
                     "  g_rampz = (uint8_t)(v >> 16);\n"
                     "  set_pair(30, (uint16_t)v);\n"
                     "}\n")
    virtual = ([(0x5B, "g_rampz")] if far_flash else []) + ([(0x5C, "g_eind")] if wide_pc else [])
    if virtual:
        text = _swap(text, "    if (a == 0x5F) return sreg_get();\n", "    if (a == 0x5F) return sreg_get();\n"
                     + "".join(f"    if (a == 0x{a:02X}) return {name};\n" for a, name in virtual))
        text = _swap(text, "  else if (a == 0x5F) sreg_set(v);\n", "  else if (a == 0x5F) sreg_set(v);\n"
                     + "".join(f"  else if (a == 0x{a:02X}) {name} = v;\n" for a, name in virtual))
    if wide_pc:
        text = _swap(text, "g_rampz;              // RAMPZ прошивки: банк 64 КБ для elpm\n",
                     "g_rampz;              // RAMPZ прошивки: банк 64 КБ для elpm\n"
                     "static volatile uint8_t g_eind;               // EIND прошивки: для eijmp\n")
        start, end = text.index("FW_NOINLINE void push16("), text.index("// Переход на адрес 0")
        text = text[:start] + _PC24 + text[end:]
    return text


_PC24 = """FW_NOINLINE void push24(uint32_t v, uint32_t at) {
  push8((uint8_t)v, at);
  push8((uint8_t)(v >> 8), at);
  push8((uint8_t)(v >> 16), at);
}
FW_NOINLINE uint32_t pop24(uint32_t at) {
  const uint8_t top = pop8(at);
  const uint8_t hi = pop8(at);
  const uint8_t lo = pop8(at);
  return ((uint32_t)top << 16) | ((uint16_t)hi << 8) | lo;
}

"""

ALU_RUNTIME = r"""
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
"""
