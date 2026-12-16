# tests/test_stage2_full.py
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from intelhex import IntelHex

sys.path.append(str(Path(__file__).parent.parent))

from core.backends.avr_backend import AVRBackend
from core.binary_verifier import BinaryVerifier
from core.toolchain_finder import check_avr_toolchain, find_avr_toolchain

# Настоящий скомпилированный фрагмент прошивки ATmega328P (26 байт):
# 0x0000: jmp 0x08          (0C 94 04 00)  <- RESET vector
# 0x0004: jmp 0x08          (0C 94 04 00)  <- INT0 vector
# 0x0008: eor r1, r1        (11 24)        <- reset_handler
# 0x000A: out 0x3f, r1      (1F BE)
# 0x000C: call 0x14         (0E 94 0A 00)  <- вызов sub_0014
# 0x0010: rjmp .-2          (FF CF)        <- бесконечный цикл
# 0x0012: nop               (00 00)
# 0x0014: ldi r24, 0x00     (80 E0)        <- sub_0014
# 0x0016: out 0x05, r24     (85 B9)
# 0x0018: ret               (08 95)
REAL_AVR_SAMPLE = bytes([
    0x0C, 0x94, 0x04, 0x00,
    0x0C, 0x94, 0x04, 0x00,
    0x11, 0x24,
    0x1F, 0xBE,
    0x0E, 0x94, 0x0A, 0x00,
    0xFF, 0xCF,
    0x00, 0x00,
    0x80, 0xE0,
    0x85, 0xB9,
    0x08, 0x95,
])

MOCK_OBJDUMP_OUTPUT = """
sample.hex:     file format ihex

Disassembly of section .sec1:

00000000 <.sec1>:
   0:\t0c 94 04 00 \tjmp\t0x8\t;  0x8
   4:\t0c 94 04 00 \tjmp\t0x8\t;  0x8
   8:\t11 24       \teor\tr1, r1
   a:\t1f be       \tout\t0x3f, r1\t; 63
   c:\t0e 94 0a 00 \tcall\t0x14\t;  0x14
  10:\tff cf       \trjmp\t.-2      \t;  0x10
  12:\t00 f0       \tbrbs\t0, .+0   \t;  0x14
  14:\t80 e0       \tldi\tr24, 0x00\t; 0
  16:\t48 65       \t.word\t0x6548\t; ????
  18:\t12 34       \tunknown
  1a:\t08 95       \tret
"""


class TestStage2Core(unittest.TestCase):
    def setUp(self):
        self.test_dir = Path(tempfile.mkdtemp())
        self.backend = AVRBackend()

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    # 1. ТЕСТ: Побитовый верификатор (100% совпадение и детектор 1 перевернутого бита)
    def test_binary_verifier_bit_exact_and_diff(self):
        orig_hex = self.test_dir / "orig.hex"
        same_hex = self.test_dir / "same.hex"
        flipped_hex = self.test_dir / "flipped.hex"
        short_hex = self.test_dir / "short.hex"

        ih = IntelHex()
        ih.puts(0, REAL_AVR_SAMPLE)
        ih.write_hex_file(str(orig_hex))
        ih.write_hex_file(str(same_hex))

        # 100% совпадение
        res_ok = BinaryVerifier.compare_files(orig_hex, same_hex)
        self.assertTrue(res_ok["is_exact_match"])
        self.assertEqual(res_ok["match_percent_bits"], 100.0)
        self.assertEqual(res_ok["sha256_original"], res_ok["sha256_reassembled"])

        # Инвертируем ровно 1 бит по адресу 0x0014
        mod = bytearray(REAL_AVR_SAMPLE)
        mod[0x14] ^= 0b00000001
        ih_mod = IntelHex()
        ih_mod.puts(0, bytes(mod))
        ih_mod.write_hex_file(str(flipped_hex))

        res_flip = BinaryVerifier.compare_files(orig_hex, flipped_hex)
        self.assertFalse(res_flip["is_exact_match"])
        self.assertEqual(len(res_flip["mismatches"]), 1)
        self.assertEqual(res_flip["mismatches"][0]["address"], "0x0014")
        self.assertEqual(res_flip["mismatches"][0]["xor_mask"], "00000001")
        self.assertEqual(res_flip["total_bits"] - res_flip["matching_bits"], 1)

        # Удаляем последний байт
        ih_short = IntelHex()
        ih_short.puts(0, REAL_AVR_SAMPLE[:-1])
        ih_short.write_hex_file(str(short_hex))
        res_short = BinaryVerifier.compare_files(orig_hex, short_hex)
        self.assertFalse(res_short["is_exact_match"])
        self.assertEqual(res_short["mismatches"][0]["reason"], "missing")

    # 2. ТЕСТ: Двухпроходный парсер AVR objdump -> ASM (метки, векторы, функции, raw data)
    def test_avr_parser_labels_and_raw_data(self):
        parsed = self.backend.parse_objdump_to_asm(
            objdump_text=MOCK_OBJDUMP_OUTPUT,
            mcu_type="atmega328p",
            source_name="sample.hex",
        )
        asm = parsed["asm_text"]

        self.assertIn("reset_handler:", asm)
        self.assertIn("sub_0014:", asm)
        self.assertIn("loc_0010:", asm)
        self.assertIn("jmp reset_handler", asm)
        self.assertIn("call sub_0014", asm)
        self.assertIn("rjmp loc_0010", asm)
        self.assertIn("brbs 0, sub_0014", asm)
        # Проверка защиты данных (.word и unknown конвертируются в .byte)
        self.assertIn(".byte 0x48, 0x65", asm)
        self.assertIn(".byte 0x12, 0x34", asm)
        # Проверка извлечения метаданных для Этапа 3 (AI)
        self.assertEqual(len(parsed["functions"]), 1)
        self.assertEqual(parsed["functions"][0]["name"], "sub_0014")
        self.assertEqual(parsed["stats"]["raw_data_words"], 2)

    # 3. ТЕСТ: Реальный полный цикл Round-Trip (если установлен AVR тулчейн)
    def test_real_avr_round_trip(self):
        ok, missing = self.backend.check_tools()
        if not ok:
            self.skipTest(
                f"AVR-тулчейн не найден (отсутствуют: {', '.join(missing)}). "
                "Чтобы включить реальную сборку и верификацию, установите Arduino IDE "
                "или avr-gcc (Ubuntu: sudo apt install binutils-avr)."
            )

        orig_hex = self.test_dir / "real_sample.hex"
        asm_out = self.test_dir / "real_sample.asm"
        reasm_hex = self.test_dir / "real_sample_reassembled.hex"

        ih = IntelHex()
        ih.puts(0, REAL_AVR_SAMPLE)
        ih.write_hex_file(str(orig_hex))

        res = self.backend.round_trip_verify(orig_hex, asm_out, reasm_hex, "atmega328p")
        self.assertTrue(res["success"], msg=f"Ошибка Round-Trip: {res.get('error')}")
        self.assertTrue(
            res["is_verified"],
            msg=f"Несовпадение бит-в-бит: {res['verification']['mismatches']}",
        )
        self.assertEqual(res["verification"]["match_percent_bits"], 100.0)


if __name__ == "__main__":
    tools = find_avr_toolchain()
    print("=== ОБНАРУЖЕНИЕ AVR-ТУЛЧЕЙНА ===")
    for name, path in vars(tools).items():
        print(f"  {name:<12}: {path or 'НЕ НАЙДЕН'}")
    print("=" * 34)
    unittest.main(verbosity=2)
    