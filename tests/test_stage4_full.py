# tests/test_stage4_full.py
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from intelhex import IntelHex

sys.path.append(str(Path(__file__).parent.parent))

from core.behavioral_verifier import BehavioralVerifier
from core.emulator.emulator_engine import EmulatorEngine
from core.terminal.serial_client import SerialClient

# Образцы прошивок
DUMMY_ORIGINAL_BYTES = bytes([0x0C, 0x94, 0x04, 0x00, 0x11, 0x24, 0x08, 0x95])
DUMMY_RECONSTRUCTED_BYTES = bytes([0x0C, 0x94, 0x04, 0x00, 0x11, 0x24, 0x08, 0x95])


class TestStage4BehavioralAndSerial(unittest.TestCase):
    def setUp(self):
        self.test_dir = Path(tempfile.mkdtemp())
        self.emulator = EmulatorEngine()
        self.verifier = BehavioralVerifier(self.emulator)

        # Создаем тестовые HEX файлы
        self.orig_hex = self.test_dir / "original.hex"
        self.rec_hex = self.test_dir / "reconstructed.hex"

        ih1 = IntelHex()
        ih1.puts(0, DUMMY_ORIGINAL_BYTES)
        ih1.write_hex_file(str(self.orig_hex))

        ih2 = IntelHex()
        ih2.puts(0, DUMMY_RECONSTRUCTED_BYTES)
        ih2.write_hex_file(str(self.rec_hex))

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    # 1. ТЕСТ: Serial Client (отправка ASCII и HEX строк)
    @patch("serial.Serial")
    def test_serial_client_text_and_hex(self, mock_serial_cls):
        mock_port = MagicMock()
        mock_port.is_open = True
        mock_port.in_waiting = 0
        mock_serial_cls.return_value = mock_port

        client = SerialClient()
        success = client.connect("COM3", 115200)
        self.assertTrue(success)
        self.assertTrue(client.is_connected)

        # Отправка текста
        client.send_text("PING")
        mock_port.write.assert_called_with(b"PING\r\n")

        # Отправка HEX последовательности
        client.send_hex("AA BB 01 FF")
        mock_port.write.assert_called_with(bytes([0xAA, 0xBB, 0x01, 0xFF]))

        client.disconnect()
        self.assertFalse(client.is_connected)

    # 2. ТЕСТ: Эмулятор и запись трассы
    def test_emulator_engine_run(self):
        test_stimuli = [
            {"name": "Init", "input": "START", "delay_ms": 10},
            {"name": "Query", "input": "GET_TEMP", "delay_ms": 10},
        ]
        res = self.emulator.run_firmware_test(self.orig_hex, test_stimuli, "atmega328p")
        self.assertTrue(res["success"])
        self.assertIn("engine", res)

    # 3. ТЕСТ: Поведенческая верификация (I/O Matching)
    def test_behavioral_verifier_matching(self):
        test_suite = [
            {"name": "Ping", "input": "PING\n", "delay_ms": 20},
            {"name": "Data Request", "input": "READ\n", "delay_ms": 20},
        ]

        report = self.verifier.verify_io_equivalence(
            original_hex=self.orig_hex,
            reconstructed_hex=self.rec_hex,
            test_suite=test_suite,
            mcu_type="atmega328p",
        )

        self.assertTrue(report["is_io_match"])
        self.assertEqual(report["match_percent"], 100.0)
        self.assertEqual(len(report["diff_report"]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)