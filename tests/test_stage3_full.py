# tests/test_stage3_full.py
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.append(str(Path(__file__).parent.parent))

from core.ai.ai_orchestrator import AIOrchestrator
from core.cpp_compiler import CppCompiler

SAMPLE_ASM = """
; ===========================================================
.section .text,"ax",@progbits
reset_handler:
    eor r1, r1                   ; 0x0008: 11 24
    out 0x3f, r1                 ; 0x000A: 1F BE
    call sub_0014                ; 0x000C: 0E 94 0A 00

sub_0014:
    ldi r24, 0x00                ; 0x0014: 80 E0
    out 0x05, r24                ; 0x0016: 85 B9
    ret                          ; 0x0018: 08 95
"""

MOCK_AI_ANNOTATION_RESPONSE = {
    "suggested_name": "turn_off_led",
    "summary": "Writes 0 to PORTB (Digital pin 8-13), turning off all connected outputs",
    "annotated_asm": "sub_0014:\n    ldi r24, 0x00 ; Load 0\n    out 0x05, r24 ; Write to PORTB\n    ret",
    "variables": [
        {"register_or_address": "r24", "inferred_name": "pinState", "type": "uint8_t", "purpose": "Output mask"}
    ],
    "vulnerabilities_and_bugs": [
        {"line_or_address": "0x0016", "severity": "INFO", "type": "direct_port_access", "description": "Direct write to PORTB without masking"}
    ],
}

MOCK_AI_CPP_RESPONSE = {
    "c_code": """#include <avr/io.h>

void turn_off_led(void) {
    // [SECURITY/BUG WARNING]: Direct write to PORTB without masking
    PORTB = 0x00;
}

int main(void) {
    turn_off_led();
    while (1) {
    }
    return 0;
}
""",
    "global_variables": [],
    "hardware_peripherals_used": ["PORTB"],
    "reconstruction_notes": "Successfully mapped sub_0014 to PORTB manipulation",
}


class TestStage3AI(unittest.TestCase):
    def setUp(self):
        self.test_dir = Path(tempfile.mkdtemp())
        self.orchestrator = AIOrchestrator(api_key="mock_key", model_name="gpt-4o-mini")
        self.compiler = CppCompiler()

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    # 1. ТЕСТ: Извлечение функции из ассемблера
    def test_extract_function_asm(self):
        func_asm = self.orchestrator.extract_function_asm(SAMPLE_ASM, "sub_0014")
        self.assertIn("sub_0014:", func_asm)
        self.assertIn("out 0x05, r24", func_asm)
        self.assertNotIn("reset_handler:", func_asm)

    # 2. ТЕСТ: AI Pipeline с Мокированием вызовов LLM
    @patch.object(AIOrchestrator, "_call_llm_json")
    def test_full_ai_pipeline_mocked(self, mock_llm):
        mock_llm.side_effect = [MOCK_AI_ANNOTATION_RESPONSE, MOCK_AI_CPP_RESPONSE]

        disasm_input = {
            "asm_text": SAMPLE_ASM,
            "functions": [{"name": "sub_0014", "address_hex": "0x0014", "callers": ["0x000C"]}],
        }

        res = self.orchestrator.full_ai_pipeline(disasm_input, "atmega328p")
        self.assertTrue(res["success"])
        self.assertEqual(len(res["annotated_functions"]), 1)
        self.assertEqual(res["annotated_functions"][0]["analysis"]["suggested_name"], "turn_off_led")
        self.assertEqual(len(res["annotated_functions"][0]["analysis"]["vulnerabilities_and_bugs"]), 1)
        self.assertIn("PORTB = 0x00;", res["reconstructed_cpp"]["c_code"])

    # 3. ТЕСТ: Реальная компиляция реконструированного C++ в .HEX через найденный avr-gcc
    def test_real_cpp_compilation(self):
        if not self.compiler.check_tools():
            self.skipTest("avr-gcc не найден, пропускаем тест реальной компиляции.")

        out_hex = self.test_dir / "compiled_output.hex"
        compile_res = self.compiler.compile_cpp(
            cpp_code=MOCK_AI_CPP_RESPONSE["c_code"],
            output_hex=out_hex,
            mcu_type="atmega328p",
        )

        self.assertTrue(compile_res["success"], msg=f"Ошибка компиляции: {compile_res.get('error')}")
        self.assertTrue(out_hex.exists())
        self.assertGreater(out_hex.stat().st_size, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)