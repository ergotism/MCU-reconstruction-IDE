/*
 * Черновой C/C++-скелет, сформированный статическим анализом (без AI).
 * MCU: ATmega328P (Arduino Uno / Nano / Pro Mini) (atmega328p), arch=avr, F_CPU=16000000 Гц
 * Плата: nano_new
 * Используйте как отправную точку для ручной реконструкции логики.
 */

#include <stdint.h>
#include <stdbool.h>
#include <avr/io.h>
#include <avr/interrupt.h>

// --- Пользовательские и обнаруженные типы/структуры ---
// sram_01da_t [auto] — обнаружена по 13 смещениям от базы 0x01DA
struct sram_01da_t {
    uint8_t _pad_00[4];
    uint16_t field_04;
    uint16_t field_06;
    uint16_t field_08;
    uint16_t field_0a;
    uint16_t field_0c;
    uint16_t field_0e;
    uint8_t field_10;
};

// --- Глобальные переменные (SRAM) ---
volatile uint16_t g_timer_ticks_0100;  // 0x0100 [auto] | xrefs: 13
uint8_t g_var_01d0;  // 0x01D0 [auto] | xrefs: 12
uint16_t g_sram_01d1;  // 0x01D1 [auto] | xrefs: 3
uint16_t g_var_01d5;  // 0x01D5 [auto] | xrefs: 16
uint8_t g_var_01d9;  // 0x01D9 [auto] | xrefs: 11
struct sram_01da_t g_struct_01da;  // 0x01DA [auto] | xrefs: 15
uint16_t g_state_01de;  // 0x01DE [auto] | xrefs: 8
uint16_t g_state_01e0;  // 0x01E0 [auto] | xrefs: 9
uint16_t g_state_01e2;  // 0x01E2 [auto] | xrefs: 2
uint16_t g_var_01e4;  // 0x01E4 [auto] | xrefs: 5
uint16_t g_var_01e6;  // 0x01E6 [auto] | xrefs: 5
uint16_t g_state_01e8;  // 0x01E8 [auto] | xrefs: 4
uint8_t g_state_01ea;  // 0x01EA [auto] | xrefs: 3
uint8_t g_sram_01eb;  // 0x01EB [auto] | xrefs: 1
uint8_t g_sram_01ec;  // 0x01EC [auto] | xrefs: 4
uint8_t g_var_01ed;  // 0x01ED [auto] | xrefs: 5
uint16_t g_state_01ee;  // 0x01EE [auto] | xrefs: 2
uint8_t g_var_01f2;  // 0x01F2 [auto] | xrefs: 5
uint16_t g_state_01f3;  // 0x01F3 [auto] | xrefs: 2
uint8_t g_state_01f7;  // 0x01F7 [auto] | xrefs: 2
uint16_t g_state_01f8;  // 0x01F8 [auto] | xrefs: 6
uint8_t g_ro_data_01fc;  // 0x01FC [auto] | xrefs: 1
uint16_t g_sram_025c;  // 0x025C [auto] | xrefs: 1
uint8_t g_sram_025e;  // 0x025E [auto] | xrefs: 1
uint8_t g_sram_025f;  // 0x025F [auto] | xrefs: 1
uint16_t g_sram_0260;  // 0x0260 [auto] | xrefs: 1
uint16_t g_state_0268;  // 0x0268 [auto] | xrefs: 2
uint16_t g_state_026a;  // 0x026A [auto] | xrefs: 2
uint16_t g_state_026c;  // 0x026C [auto] | xrefs: 3
uint16_t g_state_026e;  // 0x026E [auto] | xrefs: 5
uint16_t g_state_0270;  // 0x0270 [auto] | xrefs: 2
uint16_t g_state_0272;  // 0x0272 [auto] | xrefs: 2
uint8_t g_sram_0274;  // 0x0274 [auto] | xrefs: 1
uint8_t g_var_0275;  // 0x0275 [auto] | xrefs: 4
uint8_t g_state_0276;  // 0x0276 [auto] | xrefs: 2
uint8_t g_sram_0277;  // 0x0277 [auto] | xrefs: 1
uint8_t g_sram_0278;  // 0x0278 [auto] | xrefs: 1
uint8_t g_state_031d;  // 0x031D [auto] | xrefs: 3
uint8_t g_var_031e;  // 0x031E [auto] | xrefs: 4
uint8_t g_ro_data_031f;  // 0x031F [auto] | xrefs: 1
uint8_t g_ro_data_0320;  // 0x0320 [auto] | xrefs: 1
uint16_t g_sram_0321;  // 0x0321 [auto] | xrefs: 1

// --- Прототипы функций ---
static void sub_0000(void);  // 0x0000 (orig: sub_0000)
static void reset_handler(void);  // 0x00B8 (orig: reset_handler)
static void timer1_config(void);  // 0x00E0 (orig: sub_00e0)
static void timer0_config(void);  // 0x0170 (orig: sub_0170)
static void sub_01ba(void);  // 0x01BA (orig: sub_01ba)
static void int_0000024e(void);  // 0x024E (orig: int_0000024e)
static void timer0_config_2(void);  // 0x02BA (orig: sub_02ba)
static void timer1_config_2(void);  // 0x0360 (orig: sub_0360)
static void sub_0470(void);  // 0x0470 (orig: sub_0470)
static void sub_04b4(void);  // 0x04B4 (orig: sub_04b4)
static void sub_04cc(void);  // 0x04CC (orig: sub_04cc)
static void sub_04f4(void);  // 0x04F4 (orig: sub_04f4)
static void sub_0538(void);  // 0x0538 (orig: sub_0538)
static void sub_05d2(void);  // 0x05D2 (orig: sub_05d2)
static void sub_0648(void);  // 0x0648 (orig: sub_0648)
static void sub_06ac(void);  // 0x06AC (orig: sub_06ac)
static void sub_0724(void);  // 0x0724 (orig: sub_0724)
static void sub_0746(void);  // 0x0746 (orig: sub_0746)
static void sub_082c(void);  // 0x082C (orig: sub_082c)
static void sub_0846(void);  // 0x0846 (orig: sub_0846)
static void sub_0862(void);  // 0x0862 (orig: sub_0862)
static void sub_086a(void);  // 0x086A (orig: sub_086a)
static void sub_0934(void);  // 0x0934 (orig: sub_0934)
static void sub_0954(void);  // 0x0954 (orig: sub_0954)
static void sub_0964(void);  // 0x0964 (orig: sub_0964)
static void sub_09d0(void);  // 0x09D0 (orig: sub_09d0)
static void sub_09e4(void);  // 0x09E4 (orig: sub_09e4)
static void sub_09f0(void);  // 0x09F0 (orig: sub_09f0)
static void sub_0ba2(void);  // 0x0BA2 (orig: sub_0ba2)
static void sub_0c2c(void);  // 0x0C2C (orig: sub_0c2c)
static void sub_0d2c(void);  // 0x0D2C (orig: sub_0d2c)
static void timer1_config_3(void);  // 0x0DD6 (orig: sub_0dd6)
static void sub_21f6(void);  // 0x21F6 (orig: sub_21f6)
static void sub_2496(void);  // 0x2496 (orig: sub_2496)
static void sub_24a8(void);  // 0x24A8 (orig: sub_24a8)
static void sub_24d8(void);  // 0x24D8 (orig: sub_24d8)
static void sub_24e2(void);  // 0x24E2 (orig: sub_24e2)
static void sub_24e6(void);  // 0x24E6 (orig: sub_24e6)
static void sub_255c(void);  // 0x255C (orig: sub_255c)
static void sub_25a4(void);  // 0x25A4 (orig: sub_25a4)
static void sub_25ca(void);  // 0x25CA (orig: sub_25ca)
static void sub_2696(void);  // 0x2696 (orig: sub_2696)
static void sub_26a4(void);  // 0x26A4 (orig: sub_26a4)
static void sub_26d4(void);  // 0x26D4 (orig: sub_26d4)
static void sub_26e4(void);  // 0x26E4 (orig: sub_26e4)
static void sub_2718(void);  // 0x2718 (orig: sub_2718)
static void sub_2722(void);  // 0x2722 (orig: sub_2722)
static void eeprom_access(void);  // 0x2726 (orig: sub_2726)
static void eeprom_access_2(void);  // 0x272C (orig: sub_272c)
static void eeprom_access_3(void);  // 0x2736 (orig: sub_2736)
static void sub_2752(void);  // 0x2752 (orig: sub_2752)
static void sub_27d6(void);  // 0x27D6 (orig: sub_27d6)
static void sub_281a(void);  // 0x281A (orig: sub_281a)
static void sub_2838(void);  // 0x2838 (orig: sub_2838)
static void sub_283a(void);  // 0x283A (orig: sub_283a)
static void sub_2868(void);  // 0x2868 (orig: sub_2868)
static void sub_28be(void);  // 0x28BE (orig: sub_28be)
static void sub_2912(void);  // 0x2912 (orig: sub_2912)
static void sub_293a(void);  // 0x293A (orig: sub_293a)
static void sub_29d2(void);  // 0x29D2 (orig: sub_29d2)
static void sub_29d4(void);  // 0x29D4 (orig: sub_29d4)
static void sub_29f6(void);  // 0x29F6 (orig: sub_29f6)
static void fcn_000029f8(void);  // 0x29F8 (orig: fcn_000029f8)
static void sub_2a06(void);  // 0x2A06 (orig: sub_2a06)
static void sub_2a36(void);  // 0x2A36 (orig: sub_2a36)
static void sub_2a46(void);  // 0x2A46 (orig: sub_2a46)
static void sub_2a54(void);  // 0x2A54 (orig: sub_2a54)
static void sub_2a5e(void);  // 0x2A5E (orig: sub_2a5e)
static void sub_2a7a(void);  // 0x2A7A (orig: sub_2a7a)
static void sub_2ac4(void);  // 0x2AC4 (orig: sub_2ac4)
static void sub_2af2(void);  // 0x2AF2 (orig: sub_2af2)
static void sub_2b02(void);  // 0x2B02 (orig: sub_2b02)
static void sub_2b26(void);  // 0x2B26 (orig: sub_2b26)
static void sub_2b34(void);  // 0x2B34 (orig: sub_2b34)
static void sub_2bba(void);  // 0x2BBA (orig: sub_2bba)
static void sub_2cda(void);  // 0x2CDA (orig: sub_2cda)
static void sub_2d72(void);  // 0x2D72 (orig: sub_2d72)
static void sub_2d74(void);  // 0x2D74 (orig: sub_2d74)
static void sub_2da4(void);  // 0x2DA4 (orig: sub_2da4)
static void uart0_init_115200(void);  // 0x2F36 (orig: sub_2f36)
static void uart0_putc(void);  // 0x7F96 (orig: sub_7f96)
static void uart0_getc(void);  // 0x7FA6 (orig: sub_7fa6)
static void sub_7fbe(void);  // 0x7FBE (orig: sub_7fbe)
static void sub_7fca(void);  // 0x7FCA (orig: sub_7fca)
static void sub_7fda(void);  // 0x7FDA (orig: sub_7fda)
static void sub_7fea(void);  // 0x7FEA (orig: sub_7fea)

// 0x00DC (ISR_INT0) [original]
ISR(INT0_vect) {
    // TODO: перенести логику обработчика прерывания из ASM
}

// 0x0226 (ISR_TIMER0_OVF) [original]
ISR(TIMER0_OVF_vect) {
    // TODO: перенести логику обработчика прерывания из ASM
}

// 0x0000 (orig: sub_0000) [original] | xrefs: 4
//   [RIZIN] размер 44 Б, арг=0, лок=0
static void sub_0000(void) {
    // TODO: перенести логику из ASM
}

// 0x00B8 (orig: reset_handler) [original] | xrefs: 1
//   инструкций: 16 | XREFS (1): sub_0000
static void reset_handler(void) {
    // TODO: перенести логику из ASM
}

// 0x00E0 (orig: sub_00e0) [auto] | xrefs: 2
//   [RIZIN] размер 144 Б, арг=0, лок=0
static void timer1_config(void) {
    // TODO: перенести логику из ASM
}

// 0x0170 (orig: sub_0170) [auto] | xrefs: 2
//   [RIZIN] размер 74 Б, арг=0, лок=0
static void timer0_config(void) {
    // TODO: перенести логику из ASM
}

// 0x01BA (orig: sub_01ba) [original] | xrefs: 2
//   [RIZIN] размер 108 Б, арг=0, лок=0
static void sub_01ba(void) {
    // TODO: перенести логику из ASM
}

// 0x024E (orig: int_0000024e) [imported] | xrefs: 2
//   [RIZIN] размер 108 Б
static void int_0000024e(void) {
    // TODO: перенести логику из ASM
}

// 0x02BA (orig: sub_02ba) [auto] | xrefs: 1
//   [RIZIN] размер 166 Б, арг=0, лок=0
static void timer0_config_2(void) {
    // TODO: перенести логику из ASM
}

// 0x0360 (orig: sub_0360) [auto] | xrefs: 2
//   [RIZIN] размер 56 Б, арг=0, лок=0
static void timer1_config_2(void) {
    // TODO: перенести логику из ASM
}

// 0x0470 (orig: sub_0470) [original] | xrefs: 1
//   [RIZIN] размер 40 Б, арг=0, лок=0
static void sub_0470(void) {
    // TODO: перенести логику из ASM
}

// 0x04B4 (orig: sub_04b4) [original] | xrefs: 2
//   [RIZIN] размер 24 Б, арг=0, лок=0
static void sub_04b4(void) {
    // TODO: перенести логику из ASM
}

// 0x04CC (orig: sub_04cc) [original] | xrefs: 2
//   [RIZIN] размер 20 Б, арг=0, лок=0
static void sub_04cc(void) {
    // TODO: перенести логику из ASM
}

// 0x04F4 (orig: sub_04f4) [original] | xrefs: 3
//   [RIZIN] размер 68 Б, арг=0, лок=0
static void sub_04f4(void) {
    // TODO: перенести логику из ASM
}

// 0x0538 (orig: sub_0538) [original] | xrefs: 4
//   [RIZIN] размер 154 Б, арг=0, лок=0
static void sub_0538(void) {
    // TODO: перенести логику из ASM
}

// 0x05D2 (orig: sub_05d2) [original] | xrefs: 20
//   [RIZIN] размер 54 Б, арг=0, лок=0
static void sub_05d2(void) {
    // TODO: перенести логику из ASM
}

// 0x0648 (orig: sub_0648) [original] | xrefs: 2
//   [RIZIN] размер 100 Б, арг=0, лок=0
static void sub_0648(void) {
    // TODO: перенести логику из ASM
}

// 0x06AC (orig: sub_06ac) [original] | xrefs: 2
//   [RIZIN] размер 120 Б, арг=0, лок=0
static void sub_06ac(void) {
    // TODO: перенести логику из ASM
}

// 0x0724 (orig: sub_0724) [original] | xrefs: 5
//   [RIZIN] размер 34 Б, арг=0, лок=0
static void sub_0724(void) {
    // TODO: перенести логику из ASM
}

// 0x0746 (orig: sub_0746) [original] | xrefs: 3
//   [RIZIN] размер 230 Б, арг=0, лок=0
static void sub_0746(void) {
    // TODO: перенести логику из ASM
}

// 0x082C (orig: sub_082c) [original] | xrefs: 7
//   [RIZIN] размер 116 Б, арг=1, лок=0
static void sub_082c(void) {
    // TODO: перенести логику из ASM
}

// 0x0846 (orig: sub_0846) [original] | xrefs: 3
//   [RIZIN] размер 28 Б, арг=0, лок=0
static void sub_0846(void) {
    // TODO: перенести логику из ASM
}

// 0x0862 (orig: sub_0862) [original] | xrefs: 3
//   [RIZIN] размер 8 Б, арг=0, лок=0
static void sub_0862(void) {
    // TODO: перенести логику из ASM
}

// 0x086A (orig: sub_086a) [original] | xrefs: 6
//   [RIZIN] размер 136 Б, арг=0, лок=0
static void sub_086a(void) {
    // TODO: перенести логику из ASM
}

// 0x0934 (orig: sub_0934) [original] | xrefs: 2
//   [RIZIN] размер 32 Б, арг=0, лок=0
static void sub_0934(void) {
    // TODO: перенести логику из ASM
}

// 0x0954 (orig: sub_0954) [original] | xrefs: 15
//   [RIZIN] размер 16 Б, арг=0, лок=0
static void sub_0954(void) {
    // TODO: перенести логику из ASM
}

// 0x0964 (orig: sub_0964) [original] | xrefs: 1
//   [RIZIN] размер 108 Б, арг=0, лок=0
static void sub_0964(void) {
    // TODO: перенести логику из ASM
}

// 0x09D0 (orig: sub_09d0) [original] | xrefs: 4
//   [RIZIN] размер 86 Б, арг=0, лок=0
static void sub_09d0(void) {
    // TODO: перенести логику из ASM
}

// 0x09E4 (orig: sub_09e4) [original] | xrefs: 9
//   [RIZIN] размер 12 Б, арг=0, лок=0
static void sub_09e4(void) {
    // TODO: перенести логику из ASM
}

// 0x09F0 (orig: sub_09f0) [original] | xrefs: 2
//   [RIZIN] размер 434 Б, арг=0, лок=0
static void sub_09f0(void) {
    // TODO: перенести логику из ASM
}

// 0x0BA2 (orig: sub_0ba2) [original] | xrefs: 2
//   [RIZIN] размер 138 Б, арг=0, лок=0
static void sub_0ba2(void) {
    // TODO: перенести логику из ASM
}

// 0x0C2C (orig: sub_0c2c) [original] | xrefs: 1
//   [RIZIN] размер 256 Б, арг=0, лок=0
static void sub_0c2c(void) {
    // TODO: перенести логику из ASM
}

// 0x0D2C (orig: sub_0d2c) [original] | xrefs: 2
//   [RIZIN] размер 170 Б, арг=0, лок=0
static void sub_0d2c(void) {
    // TODO: перенести логику из ASM
}

// 0x0DD6 (orig: sub_0dd6) [auto] | xrefs: 2
//   [RIZIN] размер 122 Б, арг=0, лок=0
static void timer1_config_3(void) {
    // TODO: перенести логику из ASM
}

// 0x21F6 (orig: sub_21f6) [original] | xrefs: 1
//   [RIZIN] размер 56 Б, арг=0, лок=0
static void sub_21f6(void) {
    // TODO: перенести логику из ASM
}

// 0x2496 (orig: sub_2496) [original] | xrefs: 3
//   [RIZIN] размер 24 Б, арг=0, лок=0
static void sub_2496(void) {
    // TODO: перенести логику из ASM
}

// 0x24A8 (orig: sub_24a8) [original] | xrefs: 3
//   [RIZIN] размер 48 Б, арг=0, лок=0
static void sub_24a8(void) {
    // TODO: перенести логику из ASM
}

// 0x24D8 (orig: sub_24d8) [original] | xrefs: 28
//   [RIZIN] размер 10 Б, арг=0, лок=0
static void sub_24d8(void) {
    // TODO: перенести логику из ASM
}

// 0x24E2 (orig: sub_24e2) [original] | xrefs: 21
//   [RIZIN] размер 4 Б, арг=0, лок=0
static void sub_24e2(void) {
    // TODO: перенести логику из ASM
}

// 0x24E6 (orig: sub_24e6) [original] | xrefs: 2
//   [RIZIN] размер 118 Б, арг=0, лок=0
static void sub_24e6(void) {
    // TODO: перенести логику из ASM
}

// 0x255C (orig: sub_255c) [original] | xrefs: 3
//   [RIZIN] размер 72 Б, арг=0, лок=0
static void sub_255c(void) {
    // TODO: перенести логику из ASM
}

// 0x25A4 (orig: sub_25a4) [original] | xrefs: 18
//   [RIZIN] размер 8 Б, арг=0, лок=0
static void sub_25a4(void) {
    // TODO: перенести логику из ASM
}

// 0x25CA (orig: sub_25ca) [original] | xrefs: 1
//   [RIZIN] размер 216 Б, арг=0, лок=0
static void sub_25ca(void) {
    // TODO: перенести логику из ASM
}

// 0x2696 (orig: sub_2696) [original] | xrefs: 3
//   [RIZIN] размер 14 Б, арг=0, лок=0
static void sub_2696(void) {
    // TODO: перенести логику из ASM
}

// 0x26A4 (orig: sub_26a4) [original] | xrefs: 3
//   [RIZIN] размер 14 Б, арг=0, лок=0
static void sub_26a4(void) {
    // TODO: перенести логику из ASM
}

// 0x26D4 (orig: sub_26d4) [original] | xrefs: 3
//   [RIZIN] размер 32 Б, арг=0, лок=0
static void sub_26d4(void) {
    // TODO: перенести логику из ASM
}

// 0x26E4 (orig: sub_26e4) [original] | xrefs: 3
//   [RIZIN] размер 36 Б, арг=0, лок=0
static void sub_26e4(void) {
    // TODO: перенести логику из ASM
}

// 0x2718 (orig: sub_2718) [original] | xrefs: 4
//   инструкций: 5 | XREFS (4): sub_2868, sub_2a06, sub_2a7a (+1)
static void sub_2718(void) {
    // TODO: перенести логику из ASM
}

// 0x2722 (orig: sub_2722) [original] | xrefs: 1
//   [RIZIN] размер 4 Б, арг=0, лок=0
static void sub_2722(void) {
    // TODO: перенести логику из ASM
}

// 0x2726 (orig: sub_2726) [auto] | xrefs: 3
//   [RIZIN] размер 6 Б, арг=0, лок=0
static void eeprom_access(void) {
    // TODO: перенести логику из ASM
}

// 0x272C (orig: sub_272c) [auto] | xrefs: 1
//   [RIZIN] размер 10 Б, арг=0, лок=0
static void eeprom_access_2(void) {
    // TODO: перенести логику из ASM
}

// 0x2736 (orig: sub_2736) [auto] | xrefs: 1
//   [RIZIN] размер 28 Б, арг=0, лок=0
static void eeprom_access_3(void) {
    // TODO: перенести логику из ASM
}

// 0x2752 (orig: sub_2752) [original] | xrefs: 1
//   [RIZIN] размер 22 Б, арг=0, лок=0
static void sub_2752(void) {
    // TODO: перенести логику из ASM
}

// 0x27D6 (orig: sub_27d6) [original] | xrefs: 1
//   [RIZIN] размер 68 Б, арг=0, лок=0
static void sub_27d6(void) {
    // TODO: перенести логику из ASM
}

// 0x281A (orig: sub_281a) [original] | xrefs: 1
//   [RIZIN] размер 30 Б, арг=0, лок=0
static void sub_281a(void) {
    // TODO: перенести логику из ASM
}

// 0x2838 (orig: sub_2838) [original] | xrefs: 7
//   [RIZIN] размер 2 Б, арг=0, лок=0
static void sub_2838(void) {
    // TODO: перенести логику из ASM
}

// 0x283A (orig: sub_283a) [original] | xrefs: 8
//   [RIZIN] размер 46 Б, арг=0, лок=0
static void sub_283a(void) {
    // TODO: перенести логику из ASM
}

// 0x2868 (orig: sub_2868) [original] | xrefs: 1
//   [RIZIN] размер 110 Б, арг=0, лок=0
static void sub_2868(void) {
    // TODO: перенести логику из ASM
}

// 0x28BE (orig: sub_28be) [original] | xrefs: 2
//   [RIZIN] размер 106 Б, арг=0, лок=0
static void sub_28be(void) {
    // TODO: перенести логику из ASM
}

// 0x2912 (orig: sub_2912) [original] | xrefs: 6
//   [RIZIN] размер 8 Б, арг=0, лок=0
static void sub_2912(void) {
    // TODO: перенести логику из ASM
}

// 0x293A (orig: sub_293a) [original] | xrefs: 1
//   [RIZIN] размер 184 Б, арг=0, лок=0
static void sub_293a(void) {
    // TODO: перенести логику из ASM
}

// 0x29D2 (orig: sub_29d2) [original] | xrefs: 3
//   [RIZIN] размер 2 Б, арг=0, лок=0
static void sub_29d2(void) {
    // TODO: перенести логику из ASM
}

// 0x29D4 (orig: sub_29d4) [original] | xrefs: 2
//   [RIZIN] размер 34 Б, арг=0, лок=0
static void sub_29d4(void) {
    // TODO: перенести логику из ASM
}

// 0x29F6 (orig: sub_29f6) [original] | xrefs: 2
//   [RIZIN] размер 2 Б, арг=0, лок=0
static void sub_29f6(void) {
    // TODO: перенести логику из ASM
}

// 0x29F8 (orig: fcn_000029f8) [original] | xrefs: 1
//   [RIZIN] размер 36 Б, арг=0, лок=0
static void fcn_000029f8(void) {
    // TODO: перенести логику из ASM
}

// 0x2A06 (orig: sub_2a06) [original] | xrefs: 1
//   [RIZIN] размер 24 Б, арг=0, лок=0
static void sub_2a06(void) {
    // TODO: перенести логику из ASM
}

// 0x2A36 (orig: sub_2a36) [original] | xrefs: 1
//   [RIZIN] размер 28 Б, арг=0, лок=0
static void sub_2a36(void) {
    // TODO: перенести логику из ASM
}

// 0x2A46 (orig: sub_2a46) [original] | xrefs: 2
//   [RIZIN] размер 14 Б, арг=0, лок=0
static void sub_2a46(void) {
    // TODO: перенести логику из ASM
}

// 0x2A54 (orig: sub_2a54) [original] | xrefs: 15
//   [RIZIN] размер 10 Б, арг=0, лок=0
static void sub_2a54(void) {
    // TODO: перенести логику из ASM
}

// 0x2A5E (orig: sub_2a5e) [original] | xrefs: 16
//   [RIZIN] размер 70 Б, арг=0, лок=0
static void sub_2a5e(void) {
    // TODO: перенести логику из ASM
}

// 0x2A7A (orig: sub_2a7a) [original] | xrefs: 3
//   [RIZIN] размер 32 Б, арг=0, лок=0
static void sub_2a7a(void) {
    // TODO: перенести логику из ASM
}

// 0x2AC4 (orig: sub_2ac4) [original] | xrefs: 2
//   [RIZIN] размер 10 Б, арг=0, лок=0
static void sub_2ac4(void) {
    // TODO: перенести логику из ASM
}

// 0x2AF2 (orig: sub_2af2) [original] | xrefs: 3
//   [RIZIN] размер 16 Б, арг=0, лок=0
static void sub_2af2(void) {
    // TODO: перенести логику из ASM
}

// 0x2B02 (orig: sub_2b02) [original] | xrefs: 1
//   [RIZIN] размер 54 Б, арг=0, лок=0
static void sub_2b02(void) {
    // TODO: перенести логику из ASM
}

// 0x2B26 (orig: sub_2b26) [original] | xrefs: 1
//   [RIZIN] размер 20 Б, арг=0, лок=0
static void sub_2b26(void) {
    // TODO: перенести логику из ASM
}

// 0x2B34 (orig: sub_2b34) [original] | xrefs: 1
//   [RIZIN] размер 2 Б, арг=0, лок=0
static void sub_2b34(void) {
    // TODO: перенести логику из ASM
}

// 0x2BBA (orig: sub_2bba) [original] | xrefs: 2
//   [RIZIN] размер 46 Б, арг=0, лок=0
static void sub_2bba(void) {
    // TODO: перенести логику из ASM
}

// 0x2CDA (orig: sub_2cda) [original] | xrefs: 1
//   [RIZIN] размер 184 Б, арг=0, лок=0
static void sub_2cda(void) {
    // TODO: перенести логику из ASM
}

// 0x2D72 (orig: sub_2d72) [original] | xrefs: 3
//   [RIZIN] размер 2 Б, арг=0, лок=0
static void sub_2d72(void) {
    // TODO: перенести логику из ASM
}

// 0x2D74 (orig: sub_2d74) [original] | xrefs: 2
//   [RIZIN] размер 34 Б, арг=0, лок=0
static void sub_2d74(void) {
    // TODO: перенести логику из ASM
}

// 0x2DA4 (orig: sub_2da4) [original] | xrefs: 1
//   [RIZIN] размер 94 Б, арг=0, лок=0
static void sub_2da4(void) {
    // TODO: перенести логику из ASM
}

// 0x2F36 (orig: sub_2f36) [auto] | xrefs: 1
//   [RIZIN] размер 10 Б, арг=0, лок=0
static void uart0_init_115200(void) {
    // TODO: перенести логику из ASM
}

// 0x7F96 (orig: sub_7f96) [auto] | xrefs: 6
//   [RIZIN] размер 16 Б, арг=0, лок=0
static void uart0_putc(void) {
    // TODO: перенести логику из ASM
}

// 0x7FA6 (orig: sub_7fa6) [auto] | xrefs: 14
//   [RIZIN] размер 24 Б, арг=0, лок=0
static void uart0_getc(void) {
    // TODO: перенести логику из ASM
}

// 0x7FBE (orig: sub_7fbe) [original] | xrefs: 4
//   [RIZIN] размер 12 Б, арг=0, лок=0
static void sub_7fbe(void) {
    // TODO: перенести логику из ASM
}

// 0x7FCA (orig: sub_7fca) [original] | xrefs: 7
//   [RIZIN] размер 16 Б, арг=0, лок=0
static void sub_7fca(void) {
    // TODO: перенести логику из ASM
}

// 0x7FDA (orig: sub_7fda) [original] | xrefs: 2
//   [RIZIN] размер 16 Б, арг=0, лок=0
static void sub_7fda(void) {
    // TODO: перенести логику из ASM
}

// 0x7FEA (orig: sub_7fea) [original] | xrefs: 1
//   [RIZIN] размер 10 Б, арг=0, лок=0
static void sub_7fea(void) {
    // TODO: перенести логику из ASM
}

// Техническая точка входа для сборки скелета; это НЕ реконструированная логика.
int main(void) {
    // TODO: определить запуск/инициализацию по исходной прошивке или ASM.
    for (;;) {}
}
