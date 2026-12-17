# tests/test_stage1_full.py
import sys
import unittest
import tempfile
import shutil
import re
from pathlib import Path
from unittest.mock import patch, MagicMock

# Добавляем путь к ядру приложения
sys.path.append(str(Path(__file__).parent.parent))

from core.project_manager import ProjectManager
from core.hardware_manager import HardwareManager
from core.mcu_profiles import parse_avr_lock_bits


class TestStage1Core(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.pm = ProjectManager(self.test_dir)
        self.hw = HardwareManager()

    def tearDown(self):
        for p in Path(self.test_dir).rglob("*"):
            try:
                p.chmod(0o777)
            except Exception:
                pass
        shutil.rmtree(self.test_dir, ignore_errors=True)

    # 1. ТЕСТ: Проверка ProjectManager и прав доступа Read-Only
    def test_project_creation_and_readonly(self):
        proj_dir = self.pm.create_project("Test_Project", "atmega328p")
        self.assertTrue((proj_dir / "project.json").exists())
        self.assertTrue((proj_dir / "backup").exists())

        # Корректный Intel HEX с правильной контрольной суммой
        dummy_file = proj_dir / "firmware.hex"
        dummy_file.write_text(":100000000C9434000C9451000C9451000C94510049\n:00000001FF\n")

        saved_path, sha256_val = self.pm.save_original_firmware(dummy_file)

        self.assertTrue(saved_path.exists())
        self.assertEqual(len(sha256_val), 64)

        # Проверяем защиту от записи (PermissionError)
        with self.assertRaises(PermissionError, msg="Файл НЕ заблокирован от перезаписи!"):
            with open(saved_path, "w") as f:
                f.write("Hacked!")

    # 2. ТЕСТ: Проверка декодера Lock-битов
    def test_lock_bits_logic(self):
        res_unlocked = parse_avr_lock_bits(0xFF)
        self.assertFalse(res_unlocked["is_read_protected"])
        self.assertEqual(res_unlocked["mode"], 1)

        res_locked = parse_avr_lock_bits(0xFC)
        self.assertTrue(res_locked["is_read_protected"])
        self.assertTrue(res_locked["is_write_protected"])
        self.assertEqual(res_locked["mode"], 3)

        res_write_lock = parse_avr_lock_bits(0xFE)
        self.assertFalse(res_write_lock["is_read_protected"])
        self.assertTrue(res_write_lock["is_write_protected"])
        self.assertEqual(res_write_lock["mode"], 2)

    # 3. ТЕСТ: Валидация дампов
    def test_dump_validation(self):
        proj_dir = Path(self.test_dir)

        # Вариант А: Корректный HEX с валидной контрольной суммой (0x49)
        valid_hex = proj_dir / "valid.hex"
        valid_hex.write_text(":100000000C9434000C9451000C9451000C94510049\n:00000001FF\n")
        res_valid = self.hw._validate_dump(valid_hex)
        self.assertTrue(res_valid["is_valid"], msg=f"Ошибка валидации: {res_valid.get('reason')}")

        # Вариант Б: Залоченный чип (сплошные 0x00)
        zero_hex = proj_dir / "zero.hex"
        zero_hex.write_text(":1000000000000000000000000000000000000000F0\n:00000001FF\n")
        res_zero = self.hw._validate_dump(zero_hex)
        self.assertFalse(res_zero["is_valid"])
        self.assertIn("0x00", res_zero["reason"])

        # Вариант В: Стертый чип (сплошные 0xFF)
        ff_hex = proj_dir / "ff.hex"
        ff_hex.write_text(":10000000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00\n:00000001FF\n")
        res_ff = self.hw._validate_dump(ff_hex)
        self.assertFalse(res_ff["is_valid"])
        self.assertIn("0xFF", res_ff["reason"])

        # Вариант Г: Залоченный AVR по ISP (паттерн 00 00 01 01 02 02 ... 7F 7F)
        from intelhex import IntelHex
        lock_pat_hex = proj_dir / "lock_pattern.hex"
        ih_lp = IntelHex()
        for a in range(256):
            ih_lp[a] = (a // 2) & 0xFF
        ih_lp.write_hex_file(str(lock_pat_hex))
        res_lp = self.hw._validate_dump(lock_pat_hex)
        self.assertFalse(res_lp["is_valid"])
        self.assertTrue(res_lp.get("is_lock_pattern"))

    # 4. ТЕСТ: Эмуляция взаимодействия с avrdude с учетом путей Windows
    @patch("subprocess.run")
    def test_avrdude_hardware_handling(self, mock_subprocess):
        def side_effect(*args, **kwargs):
            cmd = args[0]
            # Ищем аргумент -U lock:r:<путь>:h без сбоев из-за двоеточий в путях Windows
            for item in cmd:
                if item.startswith("lock:r:") and item.endswith(":h"):
                    lock_file_path = item[len("lock:r:"):-len(":h")]
                    Path(lock_file_path).write_text("0x3f")
            mock_res = MagicMock()
            mock_res.returncode = 0
            mock_res.stderr = ""
            return mock_res

        mock_subprocess.side_effect = side_effect

        res = self.hw.read_mcu_security_and_fuses(port="COM3", mcu_type="atmega328p")
        self.assertTrue(res["success"], msg=f"Ошибка: {res.get('error')}")
        self.assertFalse(res["security_info"]["is_read_protected"])


if __name__ == "__main__":
    unittest.main(verbosity=2)