# tests/test_stage4_full.py
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from intelhex import IntelHex

sys.path.append(str(Path(__file__).parent.parent))

from core.behavioral_verifier import BehavioralVerifier
from core.emulator.emulator_engine import EmulatorEngine
from core.terminal.serial_client import SerialClient, SerialConfig
from core.toolchain_finder import ToolchainPaths

DUMMY_ORIGINAL_BYTES = bytes([0x0C, 0x94, 0x04, 0x00, 0x11, 0x24, 0x08, 0x95])
DUMMY_RECONSTRUCTED_BYTES = bytes([0x0C, 0x94, 0x04, 0x00, 0x11, 0x24, 0x08, 0x95])


class TestStage4BehavioralAndSerial(unittest.TestCase):
    def setUp(self):
        self.test_dir = Path(tempfile.mkdtemp())
        self.fake_simavr = self.test_dir / "simavr"
        self.fake_simavr.write_bytes(b"")

        self.emulator_no_sim = EmulatorEngine(toolchain=ToolchainPaths())
        self.verifier_no_sim = BehavioralVerifier(self.emulator_no_sim)

        self.emulator_with_sim = EmulatorEngine(toolchain=ToolchainPaths(simavr=self.fake_simavr))
        self.verifier_with_sim = BehavioralVerifier(self.emulator_with_sim)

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

    # 1. ТЕСТ: Serial Client (open_port / close_port, отправка ASCII и HEX строк)
    @patch("core.terminal.serial_client.serial.Serial")
    def test_serial_client_text_and_hex(self, mock_serial_cls):
        mock_port = MagicMock()
        mock_port.is_open = True
        mock_port.in_waiting = 0
        mock_serial_cls.return_value = mock_port

        client = SerialClient()
        try:
            success, err = client.open_port(SerialConfig(port="COM3", baudrate=115200))
            self.assertTrue(success, msg=f"Ошибка открытия порта: {err}")
            self.assertTrue(client.is_connected)

            self.assertTrue(client.send_text("PING"))
            mock_port.write.assert_called_with(b"PING\r\n")

            self.assertTrue(client.send_hex("AA BB 01 FF"))
            mock_port.write.assert_called_with(bytes([0xAA, 0xBB, 0x01, 0xFF]))
        finally:
            client.close_port()
        self.assertFalse(client.is_connected)

    # 2. ТЕСТ: Без simavr эмулятор честно сообщает о недоступности (без ложного PASS)
    def test_emulator_unavailable_without_simavr(self):
        test_stimuli = [
            {"name": "Init", "input": "START", "delay_ms": 10},
            {"name": "Query", "input": "GET_TEMP", "delay_ms": 10},
        ]
        res = self.emulator_no_sim.run_firmware_test(self.orig_hex, test_stimuli, "atmega328p")
        self.assertFalse(res["success"])
        self.assertTrue(res["is_mock"])
        self.assertEqual(res["engine"], "unavailable")

        report = self.verifier_no_sim.verify_io_equivalence(
            original_hex=self.orig_hex,
            reconstructed_hex=self.rec_hex,
            test_suite=test_stimuli,
            mcu_type="atmega328p",
        )
        self.assertFalse(report["is_io_match"])
        self.assertTrue(report["is_mock"])
        self.assertEqual(report["match_percent"], 0.0)

    # 3. ТЕСТ: CLI-обёртка пока не подаёт UART RX и не трассирует GPIO;
    # одинаковый stdout поэтому не должен считаться доказательством эквивалентности.
    @patch("core.emulator.emulator_engine.subprocess.run")
    def test_simavr_partial_uart_output_is_inconclusive(self, mock_run):
        def fake_sim(cmd, **kwargs):
            assert "input" not in kwargs
            proc = MagicMock()
            proc.returncode = 0
            proc.stdout = b"RESP:OK\r\n"
            proc.stderr = b""
            return proc

        mock_run.side_effect = fake_sim

        test_suite = [
            {"name": "Ping", "input": "PING\n"},
            {"name": "Data Request", "input": "READ\n"},
        ]

        report = self.verifier_with_sim.verify_io_equivalence(
            original_hex=self.orig_hex,
            reconstructed_hex=self.rec_hex,
            test_suite=test_suite,
            mcu_type="atmega328p",
        )

        self.assertFalse(report["success"])
        self.assertFalse(report["is_mock"])
        self.assertFalse(report["is_io_match"])
        self.assertTrue(report["inconclusive"])
        self.assertEqual(report["match_percent"], 50.0)  # наблюдался только UART TX
        self.assertIn("GPIO", report["reason"])
        self.assertIn("UART RX", report["reason"])
        self.assertEqual(len(report["diff_report"]), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
