# core/hardware_manager.py
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Union

import serial.tools.list_ports

from core.hex_utils import DEFAULT_MAX_SPAN_BYTES, load_intel_hex
from core.mcu_profiles import MCU_PROFILES

_SAFE_CLI_TOKEN_RE = re.compile(r"^[A-Za-z0-9_./:\\-]+$")


def _win_creation_flags() -> int:
    return 0x08000000 if sys.platform == "win32" else 0


def _validate_cli_arg(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Параметр '{field_name}' не может быть пустым.")
    cleaned = value.strip()
    if cleaned.startswith("-"):
        raise ValueError(f"Параметр '{field_name}' не может начинаться с '-' ({cleaned!r}).")
    if not _SAFE_CLI_TOKEN_RE.match(cleaned):
        raise ValueError(f"Параметр '{field_name}' содержит недопустимые символы ({cleaned!r}).")
    return cleaned


def _validate_avrdude_file_path(path: Path) -> Path:
    """Проверяет, что путь не содержит двоеточий внутри имени (кроме диска Windows C:\\)."""
    resolved = path.resolve()
    raw = str(resolved)
    # На Windows пропускаем ведущую букву диска вроде 'C:'
    tail = raw[2:] if (len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":") else raw
    if ":" in tail or "\x00" in raw:
        raise ValueError(
            f"Путь '{raw}' содержит двоеточие или NUL-байт, что конфликтует с синтаксисом avrdude -U."
        )
    return resolved


class HardwareManager:
    def __init__(
        self,
        avrdude_path: Union[str, Path] = "avrdude",
        avrdude_conf: Union[str, Path, None] = None,
    ):
        self.avrdude_path = str(avrdude_path)
        self.avrdude_conf = str(avrdude_conf) if avrdude_conf else None

    def _base_cmd(self, part: str, programmer: str, port: str, baudrate: int) -> list[str]:
        safe_part = _validate_cli_arg(part, "mcu_part")
        safe_prog = _validate_cli_arg(programmer, "programmer")
        safe_port = _validate_cli_arg(port, "port")
        baud = int(baudrate)
        if baud <= 0:
            raise ValueError("Скорость baudrate должна быть положительным числом.")

        cmd = [self.avrdude_path]
        if self.avrdude_conf:
            cmd.extend(["-C", self.avrdude_conf])
        cmd.extend(["-p", safe_part, "-c", safe_prog, "-P", safe_port, "-b", str(baud)])
        return cmd

    @staticmethod
    def list_serial_ports() -> list[dict]:
        """Возвращает список доступных COM-портов с описанием."""
        ports = serial.tools.list_ports.comports()
        result = []
        for p in ports:
            desc = p.description or ""
            result.append({
                "port": p.device,
                "description": desc,
                "hwid": p.hwid,
                "is_arduino": any(
                    mark in desc for mark in ["Arduino", "CH340", "FTDI", "CP210", "USB Serial"]
                ),
            })
        return result

    def read_mcu_security_and_fuses(
        self,
        port: str,
        mcu_type: str = "atmega328p",
        programmer: str = "arduino",
        baudrate: int = 115200,
        include_fuses: bool = False,
    ) -> dict:
        """
        Считывает Lock-биты (и опционально Fuse-биты lfuse/hfuse/efuse) без чтения Flash.
        Примечание: через бутлоадер Arduino (Optiboot) реальные lock/fuse-биты могут не читаться
        (возвращается 0x00) — для точной проверки нужен ISP-программатор.
        """
        profile = MCU_PROFILES.get(mcu_type)
        if not profile:
            raise ValueError(f"Неизвестный тип MCU: {mcu_type}")
        if profile.get("architecture") != "avr" or not profile.get("avrdude_part"):
            return {
                "success": False,
                "error": (
                    f"Чтение через avrdude поддерживается только для AVR "
                    f"(выбран {mcu_type}, архитектура {profile.get('architecture')})."
                ),
            }

        part = profile["avrdude_part"]
        warnings: list[str] = []

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_p = Path(tmp_dir)
            lock_file = _validate_avrdude_file_path(tmp_p / "lock.hex")
            try:
                cmd = self._base_cmd(part, programmer, port, baudrate)
            except ValueError as exc:
                return {"success": False, "error": str(exc)}
            cmd.extend(["-U", f"lock:r:{lock_file}:h"])

            fuse_files: dict[str, Path] = {}
            if include_fuses:
                fuse_names = ["lfuse", "hfuse"]
                if profile.get("has_efuse", False):
                    fuse_names.append("efuse")
                for fname in fuse_names:
                    fpath = _validate_avrdude_file_path(tmp_p / f"{fname}.hex")
                    fuse_files[fname] = fpath
                    cmd.extend(["-U", f"{fname}:r:{fpath}:h"])

            try:
                result = subprocess.run(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    errors="replace",
                    creationflags=_win_creation_flags(),
                    timeout=15,
                )
            except FileNotFoundError:
                return {"success": False, "error": "avrdude не установлен или не найден в PATH."}
            except subprocess.TimeoutExpired:
                return {"success": False, "error": "Таймаут ожидания ответа от avrdude (15 с)."}
            except OSError as exc:
                return {"success": False, "error": f"Ошибка запуска avrdude: {exc}"}

            if result.returncode != 0:
                return {"success": False, "error": f"Ошибка связи с МК: {result.stderr.strip()}"}

            if not lock_file.exists():
                return {"success": False, "error": "Файл lock-битов не был создан утилитой avrdude."}

            try:
                raw_hex = lock_file.read_text(encoding="utf-8").strip()
                lock_val = int(raw_hex, 16)
                security_info = profile["lock_bit_parser"](lock_val)

                fuses: dict[str, str] = {}
                for fname, fpath in fuse_files.items():
                    if fpath.is_file():
                        f_val = int(fpath.read_text(encoding="utf-8").strip(), 16)
                        fuses[fname] = f"0x{f_val:02X}"

                if programmer.strip().lower() == "arduino" and lock_val == 0:
                    warnings.append(
                        "Бутлоадер Arduino (Optiboot) часто возвращает 0x00 вместо реальных "
                        "lock/fuse-битов. Для точной проверки защиты используйте ISP-программатор."
                    )

                out: dict = {"success": True, "security_info": security_info}
                if include_fuses:
                    out["fuses"] = fuses
                if warnings:
                    out["warnings"] = warnings
                return out
            except Exception as e:
                return {"success": False, "error": f"Не удалось распарсить lock-бит: {e}"}

    def dump_flash(
        self,
        port: str,
        output_path: Union[str, Path],
        mcu_type: str = "atmega328p",
        programmer: str = "arduino",
        baudrate: int = 115200,
    ) -> dict:
        """Вычитывает Flash-память МК в .hex файл и проверяет её валидность."""
        profile = MCU_PROFILES.get(mcu_type)
        if not profile:
            return {"success": False, "error": f"Неизвестный тип MCU: {mcu_type}"}
        if profile.get("architecture") != "avr" or not profile.get("avrdude_part"):
            return {
                "success": False,
                "error": (
                    f"Дамп Flash через avrdude поддерживается только для AVR "
                    f"(выбран {mcu_type}). Для ARM/RISC-V/ЭБУ импортируйте .HEX/.BIN."
                ),
            }

        part = profile["avrdude_part"]
        try:
            safe_out = _validate_avrdude_file_path(Path(output_path))
            cmd = self._base_cmd(part, programmer, port, baudrate)
        except ValueError as exc:
            return {"success": False, "error": str(exc)}

        safe_out.parent.mkdir(parents=True, exist_ok=True)
        cmd.extend(["-U", f"flash:r:{safe_out}:i"])

        try:
            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                creationflags=_win_creation_flags(),
                timeout=30,
            )
        except FileNotFoundError:
            return {"success": False, "error": "avrdude не найден в PATH."}
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "Таймаут чтения Flash через avrdude (30 с)."}
        except OSError as exc:
            return {"success": False, "error": f"Ошибка запуска avrdude: {exc}"}

        if result.returncode != 0:
            return {"success": False, "error": result.stderr.strip()}

        dump_validity = self._validate_dump(safe_out)
        if not dump_validity["is_valid"]:
            try:
                safe_out.unlink(missing_ok=True)
            except OSError:
                pass
            return {
                "success": False,
                "error": f"Дамп признан невалидным: {dump_validity['reason']}",
            }

        return {"success": True, "file_path": safe_out}

    @staticmethod
    def _validate_dump(
        hex_path: Union[str, Path],
        max_span_bytes: int = DEFAULT_MAX_SPAN_BYTES,
    ) -> dict:
        """
        Проверяет дамп на целостность Intel HEX, защиту от OOM на разреженных файлах
        и отсутствие полностью стёртой/обнулённой памяти (0xFF / 0x00).
        """
        try:
            ih, segments = load_intel_hex(hex_path, max_span_bytes=max_span_bytes)
        except Exception as e:
            return {"is_valid": False, "reason": f"Повреждённый или слишком разреженный Intel HEX: {e}"}

        if not segments:
            return {"is_valid": False, "reason": "Дамп пустой (0 байт)."}

        raw_dict = ih.todict()
        values = [int(v) for k, v in raw_dict.items() if isinstance(k, int)]
        total = len(values)
        if total == 0:
            return {"is_valid": False, "reason": "Дамп пустой (0 байт)."}

        count_ff = values.count(0xFF)
        count_00 = values.count(0x00)

        # Порог 99.5% не бракует валидные короткие прошивки (например Blink ~1.4 КБ в 32 КБ = 95.5% 0xFF)
        if count_ff == total or (count_ff / total) > 0.995:
            return {"is_valid": False, "reason": "Flash стёрт или заблокирован (более 99.5% 0xFF)."}
        if count_00 == total or (count_00 / total) > 0.995:
            return {"is_valid": False, "reason": "Flash заблокирован защитой (более 99.5% 0x00)."}

        return {"is_valid": True, "reason": "OK"}
