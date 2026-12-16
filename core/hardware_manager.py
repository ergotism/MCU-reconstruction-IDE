# core/hardware_manager.py
import subprocess
import tempfile
from pathlib import Path
import serial.tools.list_ports
from core.mcu_profiles import MCU_PROFILES

class HardwareManager:
    def __init__(self, avrdude_path: str = "avrdude"):
        self.avrdude_path = avrdude_path

    @staticmethod
    def list_serial_ports() -> list[dict]:
        """Возвращает список доступных COM-портов с описанием"""
        ports = serial.tools.list_ports.comports()
        result = []
        for p in ports:
            result.append({
                "port": p.device,
                "description": p.description,
                "hwid": p.hwid,
                "is_arduino": any(mark in p.description for mark in ["Arduino", "CH340", "FTDI", "CP210", "USB Serial"])
            })
        return result

    def read_mcu_security_and_fuses(self, port: str, mcu_type: str = "atmega328p", programmer: str = "arduino", baudrate: int = 115200) -> dict:
        """
        Считывает Lock-биты и Fuse-биты без чтения всей памяти.
        """
        profile = MCU_PROFILES.get(mcu_type)
        if not profile:
            raise ValueError(f"Неизвестный тип MCU: {mcu_type}")

        part = profile["avrdude_part"]
        
        with tempfile.TemporaryDirectory() as tmp_dir:
            lock_file = Path(tmp_dir) / "lock.hex"
            
            # На Windows используем прямой путь
            cmd = [
                self.avrdude_path,
                "-p", part,
                "-c", programmer,
                "-P", port,
                "-b", str(baudrate),
                "-U", f"lock:r:{lock_file.resolve()}:h"
            ]

            creation_flags = 0x08000000 if subprocess._mswindows else 0

            try:
                result = subprocess.run(
                    cmd, 
                    stdout=subprocess.PIPE, 
                    stderr=subprocess.PIPE, 
                    text=True,
                    creationflags=creation_flags,
                    timeout=15
                )
            except FileNotFoundError:
                return {"success": False, "error": "avrdude не установлен или не найден в PATH."}

            if result.returncode != 0:
                return {
                    "success": False,
                    "error": f"Ошибка связи с МК: {result.stderr.strip()}"
                }

            if not lock_file.exists():
                return {"success": False, "error": "Файл lock-битов не был создан утилитой avrdude."}

            try:
                with open(lock_file, "r", encoding="utf-8") as f:
                    raw_hex = f.read().strip()
                lock_val = int(raw_hex, 16)
                security_info = profile["lock_bit_parser"](lock_val)
                
                return {
                    "success": True,
                    "security_info": security_info
                }
            except Exception as e:
                return {"success": False, "error": f"Не удалось распарсить lock-бит: {str(e)}"}

    def dump_flash(self, port: str, output_path: Path, mcu_type: str = "atmega328p", programmer: str = "arduino", baudrate: int = 115200) -> dict:
        """
        Вычитывает всю Flash-память МК в .hex файл и проверяет ее валидность.
        """
        profile = MCU_PROFILES.get(mcu_type)
        part = profile["avrdude_part"]
        output_path = Path(output_path).resolve()

        cmd = [
            self.avrdude_path,
            "-p", part,
            "-c", programmer,
            "-P", port,
            "-b", str(baudrate),
            "-U", f"flash:r:{output_path}:i"
        ]

        creation_flags = 0x08000000 if subprocess._mswindows else 0

        try:
            result = subprocess.run(
                cmd, 
                stdout=subprocess.PIPE, 
                stderr=subprocess.PIPE, 
                text=True,
                creationflags=creation_flags,
                timeout=30
            )
        except FileNotFoundError:
            return {"success": False, "error": "avrdude не найден в PATH."}

        if result.returncode != 0:
            return {"success": False, "error": result.stderr.strip()}

        dump_validity = self._validate_dump(output_path)
        if not dump_validity["is_valid"]:
            return {
                "success": False,
                "error": f"Дамп признан невалидным: {dump_validity['reason']}"
            }

        return {"success": True, "file_path": output_path}

    @staticmethod
    def _validate_dump(hex_path: Path) -> dict:
        """
        Проверяет дамп на целостность Intel HEX и отсутствие аппаратной защиты (сплошные 0x00 / 0xFF).
        """
        from intelhex import IntelHex
        ih = IntelHex()
        try:
            ih.loadhex(str(hex_path))
        except Exception as e:
            return {"is_valid": False, "reason": f"Поврежденный Intel HEX файл: {e}"}

        bin_data = ih.tobinarray()
        total = len(bin_data)
        if total == 0:
            return {"is_valid": False, "reason": "Дамп пустой (0 байт)."}

        count_ff = bin_data.count(0xFF)
        count_00 = bin_data.count(0x00)

        if (count_ff / total) > 0.95:
            return {"is_valid": False, "reason": "Flash стерт или заблокирован (более 95% 0xFF)."}
        if (count_00 / total) > 0.95:
            return {"is_valid": False, "reason": "Flash заблокирован защитой (более 95% 0x00)."}

        return {"is_valid": True, "reason": "OK"}