# core/hardware_manager.py
"""
Взаимодействие с AVR-микроконтроллерами и классическими платами Arduino через avrdude:
- обнаружение COM-портов;
- сброс 1200 bps (для ATmega32U4 Leonardo/Micro/Pro Micro и Nano Every);
- чтение Lock- и Fuse-битов (классические AVR и UPDI megaAVR-0);
- чтение Flash и EEPROM с динамическим таймаутом и безопасной валидацией дампа;
- запись Flash с проверкой размера и защитой от случайной перезаписи бутлоадера.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Union

import serial
import serial.tools.list_ports

from core.hex_utils import DEFAULT_MAX_SPAN_BYTES, load_intel_hex
from core.mcu_profiles import MAX_BAUDRATE, MCU_PROFILES, MIN_BAUDRATE

_SAFE_CLI_TOKEN_RE = re.compile(r"^[A-Za-z0-9_./:\\-]+$")

# USB-HID программаторы, для которых порт обычно "usb", а -b не требуется
USB_PROGRAMMERS: frozenset[str] = frozenset({
    "usbasp",
    "usbtiny",
    "avrispmkII",
    "avrisp2",
    "atmelice_isp",
    "atmelice_updi",
    "xplainedmini_updi",
    "pkobn_updi",
    "pickit4_updi",
    "snap_updi",
    "dragon_isp",
    "jtag3isp",
    "jtag3updi",
})

# Последовательные бутлоадеры (обычно не отдают реальные lock/fuse-биты и требуют -D при записи)
BOOTLOADER_PROGRAMMERS: frozenset[str] = frozenset({
    "arduino",
    "wiring",
    "avr109",
    "butterfly",
    "urclock",
})

# Программаторы, поддерживающие UPDI (ATmega4809 и др. megaAVR-0)
UPDI_PROGRAMMERS: frozenset[str] = frozenset({
    "jtag2updi",
    "serialupdi",
    "xplainedmini_updi",
    "atmelice_updi",
    "pkobn_updi",
    "pickit4_updi",
    "snap_updi",
    "jtag3updi",
})

# Единый список программаторов для GUI
AVR_PROGRAMMERS: list[tuple[str, str]] = [
    ("arduino", "arduino (Uno / Nano / Pro Mini / Optiboot)"),
    ("wiring", "wiring (Mega 2560 bootloader)"),
    ("avr109", "avr109 (Leonardo / Micro / Pro Micro — Caterina)"),
    ("urclock", "urclock (Urboot / MiniCore)"),
    ("jtag2updi", "jtag2updi (Nano Every / Arduino as UPDI)"),
    ("serialupdi", "serialupdi (Serial-UPDI, avrdude 7+)"),
    ("xplainedmini_updi", "xplainedmini_updi (Uno WiFi Rev2 mEDBG)"),
    ("usbasp", "usbasp (USBasp ISP, USB)"),
    ("usbtiny", "usbtiny (USBtinyISP, USB)"),
    ("avrispmkII", "avrispmkII (AVRISP mkII, USB)"),
    ("stk500v1", "stk500v1 (Arduino as ISP / STK500v1)"),
    ("stk500v2", "stk500v2 (STK500v2)"),
    ("atmelice_isp", "atmelice_isp (Atmel-ICE ISP, USB)"),
    ("atmelice_updi", "atmelice_updi (Atmel-ICE UPDI, USB)"),
]


def _win_creation_flags() -> int:
    return 0x08000000 if sys.platform == "win32" else 0


def is_usb_programmer(programmer: str) -> bool:
    return str(programmer or "").strip() in USB_PROGRAMMERS


def is_bootloader_programmer(programmer: str) -> bool:
    return str(programmer or "").strip().lower() in BOOTLOADER_PROGRAMMERS


def validate_baudrate(baudrate: int | str) -> int:
    """Проверяет скорость UART в диапазоне MIN_BAUDRATE..MAX_BAUDRATE (300..1 000 000)."""
    try:
        baud = int(baudrate)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Некорректная скорость baudrate: {baudrate!r}.") from exc
    if baud < MIN_BAUDRATE or baud > MAX_BAUDRATE:
        raise ValueError(
            f"Скорость baudrate должна быть в диапазоне {MIN_BAUDRATE}..{MAX_BAUDRATE} (получено {baud})."
        )
    return baud


def compute_transfer_timeout(
    byte_size: int,
    baudrate: int = 115200,
    programmer: str = "arduino",
    *,
    verify: bool = False,
) -> int:
    """Рассчитывает безопасный таймаут операции чтения/записи avrdude (30..600 с)."""
    size = max(1024, int(byte_size))
    if is_usb_programmer(programmer):
        # USBasp / AVRISP mkII / mEDBG: ориентировочно 2–8 КБ/с
        eff_bps = 2500.0
    else:
        baud = max(MIN_BAUDRATE, int(baudrate))
        # ~10 бит/байт + накладные расходы STK500/AVR109/UPDI (~14 бит/байт)
        eff_bps = baud / 14.0
    factor = 2.4 if verify else 1.6
    est = int((size / eff_bps) * factor) + 25
    return max(30, min(600, est))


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


def check_firmware_bootloader_safety(
    firmware_path: Union[str, Path],
    mcu_type: str,
    *,
    bootloader_size: int | None = None,
    programmer: str = "arduino",
    max_span_bytes: int = DEFAULT_MAX_SPAN_BYTES,
) -> dict[str, Any]:
    """
    Проверяет, помещается ли образ во Flash выбранного МК и не перекрывает ли
    область бутлоадера (для защиты от случайной перезаписи загрузчика).
    """
    profile = MCU_PROFILES.get(mcu_type)
    if not profile:
        return {"ok": False, "error": f"Неизвестный тип MCU: {mcu_type}"}

    path = Path(firmware_path)
    if not path.is_file():
        return {"ok": False, "error": f"Файл прошивки не найден: {path}"}

    flash_size = int(profile.get("flash_size", 0))
    if flash_size <= 0:
        return {"ok": False, "error": f"Для профиля {mcu_type} не задан размер Flash."}

    suffix = path.suffix.lower()
    if suffix in (".hex", ".ihex", ".ihx"):
        try:
            _ih, segments = load_intel_hex(path, max_span_bytes=max_span_bytes)
        except Exception as exc:
            return {"ok": False, "error": f"Некорректный Intel HEX: {exc}"}
        if not segments:
            return {"ok": False, "error": "Файл Intel HEX не содержит данных."}
        min_addr = min(s[0] for s in segments)
        max_addr = max(s[1] for s in segments)
        used_bytes = sum(s[1] - s[0] for s in segments)
        fmt = "i"
    elif suffix == ".bin":
        size = path.stat().st_size
        if size == 0:
            return {"ok": False, "error": "Бинарный файл прошивки пуст (0 байт)."}
        min_addr = 0
        max_addr = size
        used_bytes = size
        fmt = "r"
    else:
        return {
            "ok": False,
            "error": f"Неподдерживаемый формат файла '{suffix}'. Используйте .hex или .bin.",
        }

    if min_addr < 0 or max_addr > flash_size:
        return {
            "ok": False,
            "min_addr": min_addr,
            "max_addr": max_addr,
            "flash_size": flash_size,
            "used_bytes": used_bytes,
            "format": fmt,
            "overlaps_bootloader": False,
            "error": (
                f"Прошивка выходит за пределы Flash {mcu_type} "
                f"(0x{max_addr:X} > 0x{flash_size:X}, {flash_size // 1024} КБ)."
            ),
        }

    bl_size = int(profile.get("bootloader_size", 0) if bootloader_size is None else bootloader_size)
    app_limit = max(0, flash_size - max(0, bl_size))
    overlaps = bl_size > 0 and max_addr > app_limit
    warning = ""
    if overlaps:
        if is_bootloader_programmer(programmer):
            warning = (
                f"Образ доходит до 0x{max_addr:X} и перекрывает область бутлоадера "
                f"(граница приложения 0x{app_limit:X}, бутлоадер {bl_size} Б). "
                "Загрузчик может отклонить запись или повредить прошивку."
            )
        else:
            warning = (
                f"Образ доходит до 0x{max_addr:X} и перекрывает область бутлоадера "
                f"(граница приложения 0x{app_limit:X}, бутлоадер {bl_size} Б). "
                "При записи через ISP текущий бутлоадер будет перезаписан!"
            )

    return {
        "ok": True,
        "min_addr": min_addr,
        "max_addr": max_addr,
        "flash_size": flash_size,
        "app_limit": app_limit,
        "bootloader_size": bl_size,
        "used_bytes": used_bytes,
        "format": fmt,
        "overlaps_bootloader": overlaps,
        "warning": warning,
    }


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
        usb_mode = is_usb_programmer(safe_prog)
        raw_port = str(port or "").strip()
        if not raw_port and usb_mode:
            raw_port = "usb"
        safe_port = _validate_cli_arg(raw_port, "port")

        cmd = [self.avrdude_path]
        if self.avrdude_conf:
            cmd.extend(["-C", self.avrdude_conf])
        cmd.extend(["-p", safe_part, "-c", safe_prog, "-P", safe_port])
        if not usb_mode:
            baud = validate_baudrate(baudrate)
            cmd.extend(["-b", str(baud)])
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
                    mark in desc
                    for mark in (
                        "Arduino", "CH340", "CH341", "FTDI", "CP210",
                        "USB Serial", "Leonardo", "Micro", "SparkFun", "mEDBG",
                    )
                ),
            })
        return result

    @classmethod
    def trigger_1200bps_touch(
        cls,
        port: str,
        *,
        wait_timeout: float = 8.0,
        poll_interval: float = 0.2,
        port_lister: Callable[[], list[str]] | None = None,
    ) -> dict[str, Any]:
        """
        Выполняет «1200-bps touch» (открытие/закрытие порта на 1200 бод с DTR=False)
        для перевода плат ATmega32U4 (Leonardo/Micro/Pro Micro) и Nano Every в бутлоадер.
        Возвращает dict с `port` (возможно, новым именем COM-порта) и `switched: bool`.
        """
        clean_port = _validate_cli_arg(port, "port")
        if clean_port.lower() == "usb":
            return {"success": True, "port": clean_port, "switched": False, "warning": ""}

        def _snap() -> list[str]:
            if port_lister is not None:
                return list(port_lister())
            return [p["port"] for p in cls.list_serial_ports()]

        before = set(_snap())
        try:
            with serial.Serial(port=clean_port, baudrate=1200, timeout=0.5) as ser:
                try:
                    ser.dtr = False
                except Exception:
                    pass
                time.sleep(min(0.05, max(0.0, poll_interval)))
        except Exception as exc:
            return {
                "success": False,
                "port": clean_port,
                "switched": False,
                "error": f"Не удалось выполнить 1200-bps сброс на {clean_port}: {exc}",
            }

        deadline = time.monotonic() + max(0.1, float(wait_timeout))
        saw_disconnect = False
        while time.monotonic() < deadline:
            time.sleep(max(0.01, float(poll_interval)))
            current = set(_snap())
            added = sorted(current - before)
            if added:
                time.sleep(min(0.25, max(0.0, poll_interval)))
                return {"success": True, "port": added[0], "switched": True, "warning": ""}
            if clean_port not in current:
                saw_disconnect = True
            elif saw_disconnect and clean_port in current:
                time.sleep(min(0.25, max(0.0, poll_interval)))
                return {"success": True, "port": clean_port, "switched": True, "warning": ""}

        return {
            "success": True,
            "port": clean_port,
            "switched": False,
            "warning": (
                f"После 1200-bps сброса порт бутлоадера не сменился ({clean_port}). "
                "Если связь не установится, нажмите кнопку Reset на плате перед повтором."
            ),
        }

    def _resolve_target_port(
        self,
        port: str,
        programmer: str,
        touch_1200_bps: bool,
        resolved_port: str | None,
    ) -> tuple[str, list[str], str | None]:
        warnings: list[str] = []
        if resolved_port:
            return resolved_port, warnings, None
        if touch_1200_bps and not is_usb_programmer(programmer):
            t_res = self.trigger_1200bps_touch(port)
            if not t_res.get("success"):
                return port, warnings, str(t_res.get("error", "Ошибка 1200-bps touch."))
            if t_res.get("warning"):
                warnings.append(str(t_res["warning"]))
            return str(t_res["port"]), warnings, None
        return port, warnings, None

    def read_mcu_security_and_fuses(
        self,
        port: str,
        mcu_type: str = "atmega328p",
        programmer: str = "arduino",
        baudrate: int = 115200,
        include_fuses: bool = False,
        *,
        touch_1200_bps: bool = False,
        resolved_port: str | None = None,
    ) -> dict:
        """
        Считывает Lock-биты (и опционально Fuse-биты) без чтения Flash.
        Поддерживает классические AVR (`lfuse`/`hfuse`/`efuse`, без `efuse` у ATmega8)
        и megaAVR-0 / UPDI (`fuse0..fuse8`, `LOCKBIT=0xC5`).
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

        target_port, warnings, touch_err = self._resolve_target_port(
            port, programmer, touch_1200_bps, resolved_port
        )
        if touch_err:
            return {"success": False, "error": touch_err}

        part = profile["avrdude_part"]
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_p = Path(tmp_dir)
            lock_file = _validate_avrdude_file_path(tmp_p / "lock.hex")
            try:
                cmd = self._base_cmd(part, programmer, target_port, baudrate)
            except ValueError as exc:
                return {"success": False, "error": str(exc)}
            cmd.extend(["-U", f"lock:r:{lock_file}:h"])

            fuse_files: dict[str, Path] = {}
            if include_fuses:
                fuse_names = profile.get("fuse_names")
                if not fuse_names:
                    fuse_names = ["lfuse", "hfuse"] + (["efuse"] if profile.get("has_efuse", False) else [])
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
                    timeout=20,
                )
            except FileNotFoundError:
                return {"success": False, "error": "avrdude не установлен или не найден в PATH."}
            except subprocess.TimeoutExpired:
                return {"success": False, "error": "Таймаут ожидания ответа от avrdude (20 с)."}
            except OSError as exc:
                return {"success": False, "error": f"Ошибка запуска avrdude: {exc}"}

            if result.returncode != 0:
                return {"success": False, "error": f"Ошибка связи с МК: {result.stderr.strip()}"}

            if not lock_file.exists():
                return {"success": False, "error": "Файл lock-битов не был создан утилитой avrdude."}

            try:
                raw_hex = lock_file.read_text(encoding="utf-8").strip().split(",", 1)[0].strip()
                lock_val = int(raw_hex, 16)
                parser = profile.get("lock_bit_parser")
                security_info = parser(lock_val) if callable(parser) else {"raw_value": hex(lock_val), "description": hex(lock_val)}

                fuses: dict[str, str] = {}
                for fname, fpath in fuse_files.items():
                    if fpath.is_file():
                        tok = fpath.read_text(encoding="utf-8").strip().split(",", 1)[0].strip()
                        if tok:
                            fuses[fname] = f"0x{int(tok, 16):02X}"

                if is_bootloader_programmer(programmer) and lock_val == 0 and not profile.get("is_updi"):
                    # Serial bootloaders commonly return a placeholder 0x00 for lock/fuse
                    # reads. Do not decode that placeholder as confirmed chip protection.
                    security_info = dict(security_info)
                    security_info.update({
                        "description": (
                            "НЕИЗВЕСТНО: загрузчик вернул 0x00; это не подтверждает "
                            "аппаратную защиту. Для точного чтения нужен ISP-программатор."
                        ),
                        "is_read_protected": None,
                        "is_write_protected": None,
                        "readback_unverified": True,
                        # режимы, разобранные из заглушки 0x00, тоже неизвестны
                        **{key: None for key in ("mode", "blb0_mode", "blb1_mode")},
                        **{key: "не подтверждено" for key in ("blb0_description", "blb1_description")
                           if key in security_info},
                    })
                    warnings.append(
                        f"Бутлоадер '{programmer}' (Optiboot/Caterina/Wiring) часто возвращает 0x00 вместо "
                        "реальных lock/fuse-битов. Значение не считается подтверждённой защитой; "
                        "для точной проверки используйте ISP-программатор."
                    )

                out: dict[str, Any] = {
                    "success": True,
                    "security_info": security_info,
                    "resolved_port": target_port,
                }
                if include_fuses:
                    out["fuses"] = fuses
                    out["fuses_unverified"] = bool(
                        is_bootloader_programmer(programmer)
                        and lock_val == 0
                        and not profile.get("is_updi")
                    )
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
        *,
        touch_1200_bps: bool = False,
        resolved_port: str | None = None,
        skip_validation: bool = False,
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

        target_port, warnings, touch_err = self._resolve_target_port(
            port, programmer, touch_1200_bps, resolved_port
        )
        if touch_err:
            return {"success": False, "error": touch_err}

        part = profile["avrdude_part"]
        try:
            safe_out = _validate_avrdude_file_path(Path(output_path))
            cmd = self._base_cmd(part, programmer, target_port, baudrate)
        except ValueError as exc:
            return {"success": False, "error": str(exc)}

        safe_out.parent.mkdir(parents=True, exist_ok=True)
        cmd.extend(["-U", f"flash:r:{safe_out}:i"])
        timeout_sec = compute_transfer_timeout(
            int(profile.get("flash_size", 32 * 1024)), baudrate, programmer, verify=False
        )

        try:
            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                creationflags=_win_creation_flags(),
                timeout=timeout_sec,
            )
        except FileNotFoundError:
            return {"success": False, "error": "avrdude не найден в PATH."}
        except subprocess.TimeoutExpired:
            return {"success": False, "error": f"Таймаут чтения Flash через avrdude ({timeout_sec} с)."}
        except OSError as exc:
            return {"success": False, "error": f"Ошибка запуска avrdude: {exc}"}

        if result.returncode != 0:
            return {"success": False, "error": result.stderr.strip()}

        if not skip_validation:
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

        res: dict[str, Any] = {
            "success": True,
            "file_path": safe_out,
            "resolved_port": target_port,
            "timeout_used": timeout_sec,
        }
        if warnings:
            res["warnings"] = warnings
        return res

    def dump_eeprom(
        self,
        port: str,
        output_path: Union[str, Path],
        mcu_type: str = "atmega328p",
        programmer: str = "arduino",
        baudrate: int = 115200,
        *,
        touch_1200_bps: bool = False,
        resolved_port: str | None = None,
    ) -> dict[str, Any]:
        """Вычитывает EEPROM-память AVR в Intel HEX (чистая EEPROM 0xFF считается валидной)."""
        profile = MCU_PROFILES.get(mcu_type)
        if not profile:
            return {"success": False, "error": f"Неизвестный тип MCU: {mcu_type}"}
        if profile.get("architecture") != "avr" or not profile.get("avrdude_part"):
            return {"success": False, "error": f"Чтение EEPROM поддерживается только для AVR ({mcu_type})."}
        eeprom_size = int(profile.get("eeprom_size", 0))
        if eeprom_size <= 0:
            return {"success": False, "error": f"У профиля {mcu_type} отсутствует встроенная EEPROM."}

        target_port, warnings, touch_err = self._resolve_target_port(
            port, programmer, touch_1200_bps, resolved_port
        )
        if touch_err:
            return {"success": False, "error": touch_err}

        try:
            safe_out = _validate_avrdude_file_path(Path(output_path))
            cmd = self._base_cmd(profile["avrdude_part"], programmer, target_port, baudrate)
        except ValueError as exc:
            return {"success": False, "error": str(exc)}

        safe_out.parent.mkdir(parents=True, exist_ok=True)
        cmd.extend(["-U", f"eeprom:r:{safe_out}:i"])
        timeout_sec = compute_transfer_timeout(eeprom_size, baudrate, programmer, verify=False)

        try:
            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                creationflags=_win_creation_flags(),
                timeout=timeout_sec,
            )
        except FileNotFoundError:
            return {"success": False, "error": "avrdude не найден в PATH."}
        except subprocess.TimeoutExpired:
            return {"success": False, "error": f"Таймаут чтения EEPROM ({timeout_sec} с)."}
        except OSError as exc:
            return {"success": False, "error": f"Ошибка запуска avrdude: {exc}"}

        if result.returncode != 0:
            return {"success": False, "error": result.stderr.strip()}

        try:
            ih, _segs = load_intel_hex(safe_out)
            vals = [int(v) for k, v in ih.todict().items() if isinstance(k, int)]
        except Exception as exc:
            safe_out.unlink(missing_ok=True)
            return {"success": False, "error": f"Повреждённый HEX EEPROM: {exc}"}

        non_ff = sum(1 for v in vals if v != 0xFF)
        out: dict[str, Any] = {
            "success": True,
            "file_path": safe_out,
            "total_bytes": len(vals),
            "used_bytes": non_ff,
            "is_all_ff": non_ff == 0,
            "resolved_port": target_port,
        }
        if warnings:
            out["warnings"] = warnings
        return out

    def flash_firmware(
        self,
        port: str,
        firmware_path: Union[str, Path],
        mcu_type: str = "atmega328p",
        programmer: str = "arduino",
        baudrate: int = 115200,
        *,
        verify: bool = True,
        disable_auto_erase: bool | None = None,
        bootloader_size: int | None = None,
        allow_bootloader_overwrite: bool = False,
        touch_1200_bps: bool = False,
        resolved_port: str | None = None,
    ) -> dict[str, Any]:
        """
        Записывает `.hex` или `.bin` во Flash AVR-микроконтроллера через avrdude.
        Проверяет размер и защищает область бутлоадера от случайной перезаписи.
        """
        profile = MCU_PROFILES.get(mcu_type)
        if not profile:
            return {"success": False, "error": f"Неизвестный тип MCU: {mcu_type}"}
        if profile.get("architecture") != "avr" or not profile.get("avrdude_part"):
            return {"success": False, "error": f"Прошивка через avrdude поддерживается только для AVR ({mcu_type})."}

        safety = check_firmware_bootloader_safety(
            firmware_path,
            mcu_type,
            bootloader_size=bootloader_size,
            programmer=programmer,
        )
        if not safety.get("ok"):
            return {"success": False, "error": safety.get("error", "Ошибка проверки прошивки."), "safety": safety}

        if safety.get("overlaps_bootloader") and not allow_bootloader_overwrite:
            return {
                "success": False,
                "overlaps_bootloader": True,
                "safety": safety,
                "error": safety["warning"],
            }

        target_port, warnings, touch_err = self._resolve_target_port(
            port, programmer, touch_1200_bps, resolved_port
        )
        if touch_err:
            return {"success": False, "error": touch_err}
        if safety.get("warning"):
            warnings.append(str(safety["warning"]))

        try:
            safe_in = _validate_avrdude_file_path(Path(firmware_path))
            cmd = self._base_cmd(profile["avrdude_part"], programmer, target_port, baudrate)
        except ValueError as exc:
            return {"success": False, "error": str(exc)}

        # Для последовательных бутлоадеров (arduino/wiring/avr109) отключаем авто-стирание всего чипа (-D)
        use_dash_d = is_bootloader_programmer(programmer) if disable_auto_erase is None else bool(disable_auto_erase)
        if use_dash_d:
            cmd.append("-D")
        if not verify:
            cmd.append("-V")

        fmt = safety["format"]
        cmd.extend(["-U", f"flash:w:{safe_in}:{fmt}"])
        timeout_sec = compute_transfer_timeout(
            int(safety.get("used_bytes") or profile.get("flash_size", 32 * 1024)),
            baudrate,
            programmer,
            verify=verify,
        )

        try:
            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                creationflags=_win_creation_flags(),
                timeout=timeout_sec,
            )
        except FileNotFoundError:
            return {"success": False, "error": "avrdude не найден в PATH."}
        except subprocess.TimeoutExpired:
            return {"success": False, "error": f"Таймаут записи Flash ({timeout_sec} с)."}
        except OSError as exc:
            return {"success": False, "error": f"Ошибка запуска avrdude: {exc}"}

        if result.returncode != 0:
            return {
                "success": False,
                "error": result.stderr.strip() or result.stdout.strip() or "Ошибка записи avrdude.",
                "stdout": result.stdout,
                "stderr": result.stderr,
            }

        out: dict[str, Any] = {
            "success": True,
            "verified": bool(verify),
            "bytes_written": int(safety.get("used_bytes", 0)),
            "resolved_port": target_port,
            "timeout_used": timeout_sec,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }
        if warnings:
            out["warnings"] = warnings
        return out

    @staticmethod
    def _validate_dump(
        hex_path: Union[str, Path],
        max_span_bytes: int = DEFAULT_MAX_SPAN_BYTES,
        min_non_empty_bytes: int = 32,
    ) -> dict:
        """
        Проверяет дамп на целостность Intel HEX, защиту от OOM на разреженных файлах
        и отсутствие полностью стёртой/обнулённой памяти (0xFF / 0x00).

        Использует комбинированный порог (доля > 99.5% И менее `min_non_empty_bytes`
        значимых байт), чтобы короткие валидные скетчи на Mega 2560 (256 КБ) не
        браковались ложно.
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
        non_ff = total - count_ff
        non_00 = total - count_00

        if count_ff == total or (non_ff < min_non_empty_bytes and (count_ff / total) > 0.995):
            return {"is_valid": False, "reason": f"Flash стёрт или заблокирован (заполнено 0xFF; значимых байт: {non_ff} из {total})."}
        if count_00 == total or (non_00 < min_non_empty_bytes and (count_00 / total) > 0.995):
            return {"is_valid": False, "reason": f"Flash заблокирован защитой (заполнено 0x00; ненулевых байт: {non_00} из {total})."}

        # Классический аппаратный паттерн залоченного AVR (LB1=0, LB2=0) при чтении через ISP:
        # микроконтроллер возвращает младший байт адреса слова дважды (00 00 01 01 02 02 ... 7F 7F).
        if total >= 256 and all(a in raw_dict for a in range(256)):
            lock_hits = sum(1 for a in range(256) if int(raw_dict[a]) == ((a // 2) & 0xFF))
            if lock_hits >= 252:
                return {
                    "is_valid": False,
                    "is_lock_pattern": True,
                    "reason": (
                        "Flash защищён от чтения lock-битами (обнаружен паттерн 00 00 01 01 02 02 ...; "
                        f"совпадений {lock_hits}/256). Дамп не содержит реальную прошивку."
                    ),
                }

        return {"is_valid": True, "reason": "OK", "non_ff_bytes": non_ff, "total_bytes": total}
