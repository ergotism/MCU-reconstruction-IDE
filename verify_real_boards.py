#!/usr/bin/env python3
"""
Автоматический стенд проверки MCU Reconstruction IDE на реальных платах
Arduino Nano (ATmega328P New/Old Bootloader, ATmega168P, ATmega328PB) и
Arduino Mega 2560 (ATmega2560).

БЕЗОПАСНОСТЬ:
- По умолчанию работает в режиме ТОЛЬКО ЧТЕНИЯ (read-only): НЕ прошивает платы
  и НЕ изменяет их текущую прошивку.
- Запись тестового Blink во Flash + верификация + гарантированный откат
  оригинальной прошивки включаются ТОЛЬКО явным флагом `--allow-flash`.
- При `--allow-flash` или при любом сбое рабочая папка с read-only бэкапом
  `backup/original_*.hex` НЕ удаляется.

Примеры запуска (Windows PowerShell / CMD):
    python verify_real_boards.py
    python verify_real_boards.py --nano COM3
    python verify_real_boards.py --mega COM4
    python verify_real_boards.py --nano COM3 --mega COM4
    python verify_real_boards.py --nano COM3 --allow-flash
    python verify_real_boards.py --mock --allow-flash   # самопроверка без плат
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import traceback
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable
from unittest.mock import patch

# Выставляем offscreen для PySide6 до импорта Qt-модулей, чтобы GUI-тесты не мешали окнами
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from intelhex import IntelHex

from core.ai.ai_orchestrator import AIOrchestrator
from core.ai.firmware_agent import FirmwareAgent, apply_proposed_changes
from core.ai.prompts import get_arch_cpp_guidelines
from core.analysis.analysis_db import AnalysisDB
from core.analysis.binary_inspector import BinaryInspector
from core.backends.avr_backend import AVRBackend
from core.behavioral_verifier import BehavioralVerifier
from core.binary_verifier import BinaryVerifier
from core.config_manager import config
from core.cpp_compiler import CppCompiler, check_cpp_safety
from core.emulator.emulator_engine import EmulatorEngine
from core.git_tracker import ProjectGitTracker
from core.hardware_manager import (
    HardwareManager,
    check_firmware_bootloader_safety,
    compute_transfer_timeout,
    is_usb_programmer,
    validate_baudrate,
)
from core.hex_utils import load_intel_hex
from core.mcu_profiles import (
    ARDUINO_BOARD_PRESETS,
    MAX_BAUDRATE,
    MCU_PROFILES,
    MIN_BAUDRATE,
    STANDARD_BAUDRATES,
    get_board_preset,
)
from core.project_manager import ProjectManager
from core.toolchain_finder import ToolchainFinder, ToolchainPaths

# Минимальный bare-metal C++ Blink (~180 байт, не требует <Arduino.h>)
BLINK_CPP_TEMPLATE = """\
#include <avr/io.h>
#include <util/delay.h>

int main(void) {{
    {ddr} |= (1 << {pin});
    for (uint8_t i = 0; i < 6; ++i) {{
        {port} ^= (1 << {pin});
        _delay_ms(120);
    }}
    while (1) {{
        {port} ^= (1 << {pin});
        _delay_ms(500);
    }}
}}
"""


def _enable_windows_ansi() -> bool:
    if sys.platform != "win32":
        return sys.stdout.isatty()
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
            return True
    except Exception:
        pass
    return False


USE_COLOR = _enable_windows_ansi()


def _c(text: str, code: str) -> str:
    if not USE_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


STATUS_COLORS = {
    "PASS": "32;1",
    "FAIL": "31;1",
    "WARN": "33;1",
    "SKIP": "36",
}


def _rmtree_force(path: Path) -> None:
    """Удаляет каталог, включая Read-Only файлы backup/ на Windows и POSIX."""
    def _on_err(func: Callable[..., Any], p: str, _exc: Any) -> None:
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(p)
        except OSError:
            pass

    if path.exists():
        if sys.version_info >= (3, 12):
            shutil.rmtree(path, onexc=_on_err)
        else:
            shutil.rmtree(path, onerror=_on_err)


def _trim_hex_to_app_limit(src_hex: Path, dst_hex: Path, app_limit: int, min_cover: int = 0) -> dict[str, Any]:
    """Копирует Intel HEX строго ниже app_limit и отсекает хвостовые 0xFF для быстрой записи."""
    ih, _ = load_intel_hex(src_hex)
    raw_map = {int(k): int(v) for k, v in ih.todict().items() if isinstance(k, int) and 0 <= int(k) < app_limit}
    non_ff_addrs = [a for a, v in raw_map.items() if v != 0xFF]
    orig_max = (max(non_ff_addrs) + 1) if non_ff_addrs else 0
    target_end = min(app_limit, max(orig_max, min_cover))
    if target_end == 0:
        target_end = min(app_limit, 256)
    out = IntelHex()
    if orig_max >= min_cover and raw_map:
        for addr in sorted(raw_map):
            if addr < target_end:
                out[addr] = raw_map[addr]
    else:
        for addr in range(target_end):
            out[addr] = raw_map.get(addr, 0xFF)
    out.write_hex_file(str(dst_hex))
    return {
        "kept_bytes": len(out),
        "max_addr": target_end,
        "orig_max_addr": orig_max,
        "non_ff_bytes": len(non_ff_addrs),
    }


def _compare_hex_prefix(a_hex: Path, b_hex: Path, max_addr: int) -> tuple[bool, int, list[str]]:
    """Сравнивает два Intel HEX строго в диапазоне адресов [0, max_addr)."""
    ih_a, _ = load_intel_hex(a_hex)
    ih_b, _ = load_intel_hex(b_hex)
    map_a = {int(k): int(v) for k, v in ih_a.todict().items() if isinstance(k, int) and 0 <= int(k) < max_addr}
    map_b = {int(k): int(v) for k, v in ih_b.todict().items() if isinstance(k, int) and 0 <= int(k) < max_addr}
    all_addrs = sorted(set(map_a) | set(map_b))
    diffs: list[str] = []
    for addr in all_addrs:
        va = map_a.get(addr, 0xFF)
        vb = map_b.get(addr, 0xFF)
        if va != vb:
            if len(diffs) < 5:
                diffs.append(f"0x{addr:04X}: got 0x{va:02X}, expected 0x{vb:02X}")
    total_diffs = sum(1 for a in all_addrs if map_a.get(a, 0xFF) != map_b.get(a, 0xFF))
    return total_diffs == 0, total_diffs, diffs


def _get_tool_version(binary: Path | None) -> str:
    if binary is None or not binary.is_file():
        return "НЕ НАЙДЕН"
    flags = 0x08000000 if sys.platform == "win32" else 0
    for arg in ("--version", "-v"):
        try:
            proc = subprocess.run(
                [str(binary), arg],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                creationflags=flags,
                timeout=5,
            )
            txt = (proc.stdout or proc.stderr or "").strip()
            if txt:
                first = next((ln.strip() for ln in txt.splitlines() if ln.strip()), "")
                if first:
                    return first[:100]
        except Exception:
            pass
    return str(binary)


@dataclass
class CheckResult:
    section: str
    name: str
    status: str  # PASS | FAIL | WARN | SKIP
    detail: str = ""
    duration_s: float = 0.0
    extra: dict[str, Any] = field(default_factory=dict)


class TestReporter:
    def __init__(self) -> None:
        self.results: list[CheckResult] = []
        self.started_at = datetime.now()
        self.metadata: dict[str, Any] = {
            "started_at": self.started_at.isoformat(timespec="seconds"),
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "repo_root": str(ROOT_DIR),
        }

    def banner(self, title: str) -> None:
        line = "=" * 78
        print(f"\n{_c(line, '34')}\n{_c('  ' + title, '1')}\n{_c(line, '34')}")

    def section(self, title: str) -> None:
        print(f"\n{_c('--- ' + title + ' ---', '36;1')}")

    def record(
        self,
        section: str,
        name: str,
        status: str,
        detail: str = "",
        duration_s: float = 0.0,
        extra: dict[str, Any] | None = None,
    ) -> CheckResult:
        item = CheckResult(
            section=section,
            name=name,
            status=status,
            detail=detail,
            duration_s=round(duration_s, 3),
            extra=dict(extra or {}),
        )
        self.results.append(item)
        tag = _c(f"[{status:4s}]", STATUS_COLORS.get(status, "0"))
        t_str = f" ({duration_s:.2f}s)" if duration_s >= 0.05 else ""
        msg = f"  {tag} {name}{t_str}"
        if detail:
            msg += f" — {detail}"
        print(msg)
        return item

    def counts(self) -> dict[str, int]:
        out = {"PASS": 0, "FAIL": 0, "WARN": 0, "SKIP": 0}
        for r in self.results:
            out[r.status] = out.get(r.status, 0) + 1
        return out

    def save(self, txt_path: Path, json_path: Path) -> None:
        finished = datetime.now()
        cnt = self.counts()
        payload = {
            "metadata": {
                **self.metadata,
                "finished_at": finished.isoformat(timespec="seconds"),
                "elapsed_s": round((finished - self.started_at).total_seconds(), 2),
            },
            "summary": cnt,
            "checks": [asdict(r) for r in self.results],
        }
        json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

        lines = [
            "=" * 78,
            "MCU RECONSTRUCTION IDE — ОТЧЁТ ПРОВЕРКИ НА РЕАЛЬНЫХ ПЛАТАХ ARDUINO",
            f"Начало:    {payload['metadata']['started_at']}",
            f"Окончание: {payload['metadata']['finished_at']} ({payload['metadata']['elapsed_s']} с)",
            f"Система:   {payload['metadata']['platform']} | Python {payload['metadata']['python']}",
            f"Режим:     {payload['metadata'].get('mode', 'real')}",
            "=" * 78,
            "",
        ]
        cur_sec = None
        for r in self.results:
            if r.section != cur_sec:
                cur_sec = r.section
                lines.append(f"## {cur_sec}")
            t_str = f" ({r.duration_s:.2f}s)" if r.duration_s >= 0.05 else ""
            lines.append(f"  [{r.status:4s}] {r.name}{t_str}" + (f" — {r.detail}" if r.detail else ""))
        lines.extend([
            "",
            "=" * 78,
            f"ИТОГ: PASS={cnt['PASS']} | WARN={cnt['WARN']} | FAIL={cnt['FAIL']} | SKIP={cnt['SKIP']}",
            "=" * 78,
        ])
        txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Общие вспомогательные проверки (Блок 0)
# ---------------------------------------------------------------------------

def check_environment(rep: TestReporter, custom_tc_dir: str | None) -> tuple[ToolchainPaths, Any]:
    sec = "0. Окружение и тулчейн"
    rep.section(sec)

    # Python >= 3.10
    v_ok = sys.version_info >= (3, 10)
    rep.record(sec, "Версия Python", "PASS" if v_ok else "WARN", f"{sys.version.split()[0]} (рек. >= 3.10)")

    # Зависимости
    qapp = None
    for mod_name, required in (
        ("intelhex", True),
        ("serial", True),
        ("pydantic", True),
        ("PySide6", True),
        ("litellm", False),
        ("capstone", False),
    ):
        try:
            importlib.import_module(mod_name)
            rep.record(sec, f"Пакет {mod_name}", "PASS", "установлен")
        except ImportError:
            rep.record(
                sec,
                f"Пакет {mod_name}",
                "FAIL" if required else "WARN",
                "НЕ установлен" + ("" if required else " (опционально)"),
            )

    try:
        from PySide6.QtWidgets import QApplication
        qapp = QApplication.instance() or QApplication([])
    except Exception as exc:
        rep.record(sec, "QApplication (offscreen)", "WARN", str(exc))

    # Git
    git_bin = shutil.which("git")
    rep.record(
        sec,
        "Git CLI",
        "PASS" if git_bin else "WARN",
        _get_tool_version(Path(git_bin)) if git_bin else "не найден (вкладка Git будет отключена)",
    )

    # AVR Toolchain
    tc = ToolchainFinder.find_all_tools(
        custom_bin_dir=custom_tc_dir or config.get("custom_toolchain_dir") or None,
        custom_avrdude_path=config.get("custom_avrdude_path") or None,
        custom_simavr_path=config.get("custom_simavr_path") or None,
        force_refresh=True,
    )
    for label, path_val, required in (
        ("avr-gcc", tc.avr_gcc, True),
        ("avr-g++", tc.avr_gpp, True),
        ("avr-as", tc.avr_as, True),
        ("avr-objdump", tc.avr_objdump, True),
        ("avr-objcopy", tc.avr_objcopy, True),
        ("avrdude", tc.avrdude, True),
        ("avrdude.conf", tc.avrdude_conf, False),
        ("simavr", tc.simavr, False),
    ):
        if label == "avrdude.conf":
            ok = path_val is not None and path_val.is_file()
            rep.record(sec, label, "PASS" if ok else "WARN", str(path_val) if ok else "не указан (avrdude возьмёт системный)")
        else:
            ok = path_val is not None and path_val.is_file()
            info = _get_tool_version(path_val) if ok else "НЕ НАЙДЕН"
            rep.record(
                sec,
                label,
                "PASS" if ok else ("FAIL" if required else "SKIP"),
                info,
            )

    # Диапазон бод и пресеты
    bauds_ok = (
        MIN_BAUDRATE == 300
        and MAX_BAUDRATE == 1_000_000
        and STANDARD_BAUDRATES[0] == 300
        and STANDARD_BAUDRATES[-1] == 1_000_000
        and validate_baudrate(300) == 300
        and validate_baudrate(1_000_000) == 1_000_000
    )
    rep.record(
        sec,
        "Диапазон baudrate 300..1 000 000",
        "PASS" if bauds_ok else "FAIL",
        f"{len(STANDARD_BAUDRATES)} значений ({STANDARD_BAUDRATES[0]}..{STANDARD_BAUDRATES[-1]})",
    )
    avr_count = sum(1 for p in MCU_PROFILES.values() if p.get("architecture") == "avr")
    rep.record(
        sec,
        "Профили MCU и пресеты Arduino",
        "PASS",
        f"{avr_count} AVR профилей, {len(ARDUINO_BOARD_PRESETS)} пресетов плат",
    )

    # COM-порты
    ports = HardwareManager.list_serial_ports()
    if ports:
        summary = ", ".join(f"{p['port']} ({p['description'][:28]})" for p in ports)
        rep.record(sec, "COM-порты системы", "PASS", f"найдено {len(ports)}: {summary}")
    else:
        rep.record(sec, "COM-порты системы", "WARN", "не обнаружены")

    return tc, qapp


# ---------------------------------------------------------------------------
# Проверка одной реальной платы (Nano или Mega 2560)
# ---------------------------------------------------------------------------

def _detect_nano_preset(
    hw: HardwareManager,
    port: str,
    requested_preset: str,
    explicit_baud: int | None,
    explicit_prog: str | None,
) -> tuple[str, dict[str, Any], dict[str, Any] | None]:
    """Подбирает бутлоадер Arduino Nano (New 115200 -> Old 57600 -> 168P 19200)."""
    if requested_preset != "auto":
        preset = get_board_preset(requested_preset) or dict(ARDUINO_BOARD_PRESETS["nano_new"])
        if explicit_baud is not None:
            preset["baudrate"] = explicit_baud
        if explicit_prog is not None:
            preset["programmer"] = explicit_prog
        return requested_preset, preset, None

    candidates = ["nano_new", "nano_old", "nano_168", "nano_328pb"]
    last_res: dict[str, Any] | None = None
    for bid in candidates:
        preset = dict(ARDUINO_BOARD_PRESETS[bid])
        if explicit_baud is not None:
            preset["baudrate"] = explicit_baud
        if explicit_prog is not None:
            preset["programmer"] = explicit_prog
        print(f"    ... пробую {preset['name']} ({preset['programmer']} @ {preset['baudrate']} бод)...")
        res = hw.read_mcu_security_and_fuses(
            port=port,
            mcu_type=preset["mcu"],
            programmer=preset["programmer"],
            baudrate=int(preset["baudrate"]),
            include_fuses=True,
        )
        last_res = res
        if res.get("success"):
            return bid, preset, res
        time.sleep(0.25)

    # Не определилось — вернём nano_new и последнюю ошибку
    fallback = dict(ARDUINO_BOARD_PRESETS["nano_new"])
    if explicit_baud is not None:
        fallback["baudrate"] = explicit_baud
    if explicit_prog is not None:
        fallback["programmer"] = explicit_prog
    return "nano_new", fallback, last_res


def _native_resp(content: str = "", tool_calls: list[dict[str, Any]] | None = None) -> Any:
    tcs = []
    for i, tc in enumerate(tool_calls or []):
        tcs.append(
            SimpleNamespace(
                id=f"call_{i}",
                function=SimpleNamespace(
                    name=tc["name"],
                    arguments=json.dumps(tc.get("arguments", {}), ensure_ascii=False),
                ),
            )
        )
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=content, tool_calls=tcs or None))])


def run_board_suite(
    rep: TestReporter,
    *,
    label: str,
    board_kind: str,  # "nano" | "mega" | "custom"
    port: str,
    preset_id: str,
    explicit_baud: int | None,
    explicit_prog: str | None,
    tc: ToolchainPaths,
    work_root: Path,
    qapp: Any,
    args: argparse.Namespace,
) -> bool:
    """Прогоняет полный конвейер IDE для одной подключённой платы. Возвращает True, если все FAIL == 0."""
    fail_before = rep.counts()["FAIL"]
    rep.banner(f"ПЛАТА: {label}  |  порт: {port}")

    hw = HardwareManager(
        avrdude_path=str(tc.avrdude) if tc.avrdude else "avrdude",
        avrdude_conf=tc.avrdude_conf,
    )
    has_avrdude = tc.avrdude is not None and tc.avrdude.is_file()
    has_avr_tools = tc.is_avr_complete()

    # ------------------------------------------------------------------
    # 1. Связь с платой, Lock/Fuse, Flash и EEPROM
    # ------------------------------------------------------------------
    sec1 = f"[{label}] 1. Связь с платой и дамп"
    rep.section(sec1)

    if board_kind == "nano":
        if has_avrdude:
            resolved_bid, preset, pre_sec = _detect_nano_preset(hw, port, preset_id, explicit_baud, explicit_prog)
        else:
            resolved_bid = "nano_new" if preset_id == "auto" else preset_id
            preset = get_board_preset(resolved_bid) or dict(ARDUINO_BOARD_PRESETS["nano_new"])
            pre_sec = None
    else:
        resolved_bid = preset_id
        preset = get_board_preset(resolved_bid) or dict(ARDUINO_BOARD_PRESETS["mega_2560"])
        if explicit_baud is not None:
            preset["baudrate"] = explicit_baud
        if explicit_prog is not None:
            preset["programmer"] = explicit_prog
        pre_sec = None

    mcu = str(preset["mcu"])
    f_cpu = int(preset["f_cpu"])
    programmer = str(preset["programmer"])
    baudrate = int(preset["baudrate"])
    bl_size = int(preset.get("bootloader_size", 0))
    touch_1200 = bool(preset.get("touch_1200_bps", False))
    prof = MCU_PROFILES[mcu]

    rep.record(
        sec1,
        "Конфигурация платы",
        "PASS",
        f"{preset['name']} | mcu={mcu}, F_CPU={f_cpu // 1_000_000} MHz, "
        f"prog={programmer}, baud={baudrate}, bootloader={bl_size} B",
    )

    board_dir = work_root / f"{board_kind}_{mcu}"
    board_dir.mkdir(parents=True, exist_ok=True)
    tmp_flash = board_dir / "raw_flash_dump.hex"
    tmp_eeprom = board_dir / "raw_eeprom_dump.hex"
    flash_ok = False
    eeprom_ok = False
    resolved_port = port

    if not has_avrdude:
        rep.record(sec1, "Чтение с платы (avrdude)", "FAIL", "avrdude не найден — установите AVR toolchain / Arduino IDE")
        return False

    # 1200-bps touch (для 32U4/Nano Every при custom)
    if touch_1200 and not is_usb_programmer(programmer):
        t0 = time.monotonic()
        tr = hw.trigger_1200bps_touch(port)
        if tr.get("success"):
            resolved_port = str(tr["port"])
            rep.record(sec1, "1200-bps сброс", "PASS", f"порт бутлоадера: {resolved_port}", time.monotonic() - t0)
        else:
            rep.record(sec1, "1200-bps сброс", "WARN", str(tr.get("error", "")), time.monotonic() - t0)

    # Lock & Fuses
    t0 = time.monotonic()
    sec_res = pre_sec if pre_sec is not None else hw.read_mcu_security_and_fuses(
        port=port,
        mcu_type=mcu,
        programmer=programmer,
        baudrate=baudrate,
        include_fuses=True,
        resolved_port=resolved_port,
    )
    dt = time.monotonic() - t0
    if sec_res.get("success"):
        sinfo = sec_res.get("security_info") or {}
        fuses = sec_res.get("fuses") or {}
        fuse_str = ", ".join(f"{k}={v}" for k, v in fuses.items())
        warns = sec_res.get("warnings") or []
        detail = f"lock={sinfo.get('raw_value')} ({sinfo.get('description')}); {fuse_str}"
        if warns:
            detail += " | прим.: бутлоадер вернул 0x00 (норма для Optiboot/Wiring)"
        rep.record(sec1, "Чтение Lock и Fuse-битов", "PASS", detail, dt)
    else:
        rep.record(sec1, "Чтение Lock и Fuse-битов", "FAIL", str(sec_res.get("error", ""))[:220], dt)
        # Если даже Lock не читается, плата может быть не на том порту/скорости — всё равно пробуем dump для диагностики

    time.sleep(0.3 if not args.mock else 0.0)

    # Dump Flash
    est_timeout = compute_transfer_timeout(int(prof["flash_size"]), baudrate, programmer)
    print(f"    ... считываю Flash {prof['flash_size'] // 1024} КБ (таймаут {est_timeout} с)...")
    t0 = time.monotonic()
    dump_res = hw.dump_flash(
        port=port,
        output_path=tmp_flash,
        mcu_type=mcu,
        programmer=programmer,
        baudrate=baudrate,
        resolved_port=resolved_port,
    )
    dt = time.monotonic() - t0
    if dump_res.get("success") and tmp_flash.is_file():
        flash_ok = True
        ih_d, segs_d = load_intel_hex(tmp_flash)
        raw_vals = [int(v) for k, v in ih_d.todict().items() if isinstance(k, int)]
        non_ff = sum(1 for v in raw_vals if v != 0xFF)
        rep.record(
            sec1,
            "Дамп Flash (dump_flash)",
            "PASS",
            f"{len(raw_vals)} Б (значимых !=0xFF: {non_ff} Б, сегментов: {len(segs_d)}, файл {tmp_flash.stat().st_size} Б)",
            dt,
        )
    else:
        rep.record(sec1, "Дамп Flash (dump_flash)", "FAIL", str(dump_res.get("error", ""))[:260], dt)
        return False

    time.sleep(0.3 if not args.mock else 0.0)

    # Dump EEPROM
    if args.no_eeprom:
        rep.record(sec1, "Дамп EEPROM", "SKIP", "отключено флагом --no-eeprom")
    elif int(prof.get("eeprom_size", 0)) <= 0:
        rep.record(sec1, "Дамп EEPROM", "SKIP", "у МК нет EEPROM")
    else:
        t0 = time.monotonic()
        ee_res = hw.dump_eeprom(
            port=port,
            output_path=tmp_eeprom,
            mcu_type=mcu,
            programmer=programmer,
            baudrate=baudrate,
            resolved_port=resolved_port,
        )
        dt = time.monotonic() - t0
        if ee_res.get("success") and tmp_eeprom.is_file():
            eeprom_ok = True
            note = "пуста (всё 0xFF)" if ee_res.get("is_all_ff") else f"занято {ee_res['used_bytes']} / {ee_res['total_bytes']} Б"
            rep.record(sec1, "Дамп EEPROM (dump_eeprom)", "PASS", note, dt)
        else:
            # На некоторых старых бутлоадерах Optiboot чтение EEPROM не поддержано
            rep.record(sec1, "Дамп EEPROM (dump_eeprom)", "WARN", str(ee_res.get("error", ""))[:220], dt)

    # ------------------------------------------------------------------
    # 2. Проект, бэкап и защита Read-Only
    # ------------------------------------------------------------------
    sec2 = f"[{label}] 2. Проект и Read-Only бэкап"
    rep.section(sec2)

    ws_dir = board_dir / "workspace"
    pm = ProjectManager(ws_dir)
    proj_name = f"verify_{board_kind}_{datetime.now().strftime('%H%M%S')}"
    proj_dir = pm.create_project(proj_name, mcu, board_id=resolved_bid, f_cpu=f_cpu)
    saved_fw, fw_sha = pm.save_original_firmware(tmp_flash)
    rep.record(sec2, "Сохранение оригинала в backup/", "PASS", f"{saved_fw.name}, SHA-256={fw_sha[:16]}...")

    # Проверка Read-Only ОС
    ro_blocked = False
    try:
        with open(saved_fw, "ab") as f:
            f.write(b"\n")
    except PermissionError:
        ro_blocked = True
    except OSError:
        ro_blocked = True
    if os.name != "nt" and os.geteuid() == 0:
        rep.record(sec2, "OS Read-Only защита", "SKIP", "запуск от root")
    else:
        rep.record(sec2, "OS Read-Only защита", "PASS" if ro_blocked else "FAIL", "перезапись заблокирована ОС" if ro_blocked else "ФАЙЛ ПЕРЕЗАПИСАЛСЯ!")

    # Повторный save_original_firmware должен быть отклонён
    dup_blocked = False
    try:
        pm.save_original_firmware(tmp_flash)
    except FileExistsError:
        dup_blocked = True
    rep.record(sec2, "Запрет повторной перезаписи оригинала", "PASS" if dup_blocked else "FAIL")

    if eeprom_ok:
        ee_saved, ee_sha = pm.save_eeprom_dump(tmp_eeprom)
        rep.record(sec2, "Сохранение EEPROM в backup/", "PASS", f"{ee_saved.name}, SHA-256={ee_sha[:16]}...")

    # Переоткрытие проекта
    pm2 = ProjectManager(ws_dir)
    meta = pm2.open_project(proj_dir)
    reopen_ok = (
        meta.get("target_mcu") == mcu
        and meta.get("board_id") == resolved_bid
        and meta.get("f_cpu") == f_cpu
        and meta.get("sha256") == fw_sha
    )
    rep.record(sec2, "Переоткрытие проекта (project.json)", "PASS" if reopen_ok else "FAIL", f"board_id={meta.get('board_id')}, f_cpu={meta.get('f_cpu')}")

    # ------------------------------------------------------------------
    # 3. BinaryInspector (Strings, Hex, Энтропия)
    # ------------------------------------------------------------------
    sec3 = f"[{label}] 3. BinaryInspector (Strings / Hex / Энтропия)"
    rep.section(sec3)

    t0 = time.monotonic()
    inspector = BinaryInspector.from_file(saved_fw, mcu_type=mcu)
    first_addr = inspector.segments[0][1] if inspector.segments else 0
    rb = inspector.read_bytes(first_addr, length=16)
    words = inspector.decode_integers(rb["data"], "u16le")
    dump_txt = inspector.format_hex_dump(first_addr, length=64)
    rep.record(
        sec3,
        "Чтение байт и Hex-дамп",
        "PASS" if (rb["length"] > 0 and len(dump_txt.splitlines()) >= 1) else "FAIL",
        f"всего {inspector.total_bytes} Б, первые u16le={[hex(w) for w in words[:4]]}",
        time.monotonic() - t0,
    )

    t0 = time.monotonic()
    strings = inspector.extract_strings(min_len=4)
    sample_s = ", ".join(repr(s.text[:24]) for s in strings[:5]) or "(строк нет)"
    rep.record(sec3, "Извлечение строк (ASCII/UTF-16)", "PASS", f"найдено {len(strings)} | примеры: {sample_s}", time.monotonic() - t0)

    t0 = time.monotonic()
    ent = inspector.compute_entropy()
    seg0 = ent["segments"][0] if ent["segments"] else {}
    rep.record(
        sec3,
        "Карта энтропии Шеннона",
        "PASS" if ent["blocks"] else "FAIL",
        f"блоков={len(ent['blocks'])} (по {ent['block_size']} Б), avg={ent['overall_avg']}, "
        f"max={seg0.get('max_entropy')}, пусто={seg0.get('empty_percent')}%",
        time.monotonic() - t0,
    )

    # ------------------------------------------------------------------
    # 4. Дизассемблирование, обратная сборка и Bit-Exact верификация
    # ------------------------------------------------------------------
    sec4 = f"[{label}] 4. Дизассемблирование и Bit-Exact Round-Trip"
    rep.section(sec4)

    asm_out = proj_dir / "disasm" / "firmware.asm"
    reasm_out = proj_dir / "disasm" / "reasm.hex"
    disasm_meta: dict[str, Any] = {}
    raw_asm = ""
    db = AnalysisDB(mcu_type=mcu, architecture="avr", firmware_sha256=fw_sha)
    backend = AVRBackend(toolchain=tc)

    if not has_avr_tools:
        rep.record(sec4, "AVRBackend round_trip_verify", "FAIL", "неполный AVR toolchain")
    else:
        t0 = time.monotonic()
        rt = backend.round_trip_verify(saved_fw, asm_out, reasm_out, mcu_type=mcu)
        dt = time.monotonic() - t0
        if rt.get("success") and rt.get("verification"):
            ver = rt["verification"]
            disasm_meta = rt.get("disassembly") or {}
            raw_asm = disasm_meta.get("asm_text") or (asm_out.read_text(encoding="utf-8", errors="replace") if asm_out.is_file() else "")
            fns = disasm_meta.get("functions") or []
            vt = disasm_meta.get("vector_table") or []
            exact = bool(ver.get("is_exact_match"))
            pct = float(ver.get("match_percent_bits", 0.0))
            detail = (
                f"совпадение={pct:.4f}% (exact={exact}), ASM={len(raw_asm.splitlines())} строк, "
                f"функций={len(fns)}, векторов={len(vt)}"
            )
            if not exact:
                mm = ver.get("mismatches") or []
                preview = "; ".join(
                    f"{m.get('address_hex', m.get('address'))}: orig={m.get('orig_hex', m.get('original'))} vs rec={m.get('recon_hex', m.get('reconstructed'))}"
                    for m in mm[:5]
                )
                detail += f" | первые расхождения: {preview}"
            rep.record(sec4, "Round-Trip (disasm -> as -> ld -> verify)", "PASS" if exact else "FAIL", detail, dt)
            pm.update_verification_status(asm_bit_exact=exact)

            # Правка комментария в ASM + пересборка verify_asm_file
            if exact:
                t0 = time.monotonic()
                edited_asm = "; verify_real_boards smoke comment\n" + raw_asm
                pm.save_disasm(edited_asm)
                re_res = backend.verify_asm_file(
                    saved_fw, asm_out, reasm_out, mcu_type=mcu, segments=disasm_meta.get("segments")
                )
                re_exact = bool(re_res.get("success") and (re_res.get("verification") or {}).get("is_exact_match"))
                rep.record(
                    sec4,
                    "Пересборка ASM после правки комментария",
                    "PASS" if re_exact else "FAIL",
                    "100% bit-exact сохранён" if re_exact else str(re_res.get("error", "расхождение байт"))[:200],
                    time.monotonic() - t0,
                )
        else:
            rep.record(sec4, "Round-Trip (disasm -> as -> ld -> verify)", "FAIL", str(rt.get("error", ""))[:260], dt)

    # AnalysisDB: слои, overlay, undo/redo, save/load
    t0 = time.monotonic()
    db.sync_from_disassembly(disasm_meta or {"functions": [{"name": "sub_0000", "address": 0}]}, mcu_type=mcu, architecture="avr")
    if not db.functions:
        db.sync_from_disassembly({"functions": [{"name": "reset_entry", "address": 0}]}, mcu_type=mcu, architecture="avr")
    first_fn = next(iter(db.functions.values()))
    orig_fn_name = first_fn.original_name
    with db.transaction("Test rename", layer="ai"):
        db.set_function_name(first_fn.address, "test_renamed_fn", layer="ai")
        db.set_comment(first_fn.address, "Smoke annotation", layer="ai")
    sample_asm = raw_asm[:20000] if (raw_asm and (orig_fn_name in raw_asm[:20000] or first_fn.address_hex[2:] in raw_asm[:20000])) else f"{orig_fn_name}:\n    nop\n"
    rendered = db.render_annotated_asm(sample_asm)
    db.promote_symbol(f"func:{first_fn.address_hex}", from_layer="ai", to_layer="user")
    promoted_layer = db.resolve_function_name(first_fn.address)["layer"]
    pm.save_analysis_db(db)
    db_loaded = pm.load_analysis_db(default_mcu=mcu, default_arch="avr")
    db_ok = (
        promoted_layer == "user"
        and db_loaded.resolve_function_name(first_fn.address)["name"] == "test_renamed_fn"
        and ("Smoke annotation" in rendered or "[AI RENAME]" in rendered or "test_renamed_fn" in rendered)
    )
    db.undo()
    db.undo()
    undo_ok = db.resolve_function_name(first_fn.address)["name"] == orig_fn_name
    db.redo()
    db.undo()
    pm.save_analysis_db(db)
    rep.record(
        sec4,
        "AnalysisDB (слои, overlay, promote, undo/redo, JSON)",
        "PASS" if (db_ok and undo_ok) else "FAIL",
        f"функций в БД: {len(db.functions)}",
        time.monotonic() - t0,
    )

    # 4b. Статический автоанализ (без AI), compact/verbose/substitute и C-скелет
    t0 = time.monotonic()
    try:
        from core.analysis.c_skeleton import generate_c_skeleton
        from core.analysis.static_analyzer import StaticAnalysisPipeline

        sa_asm = raw_asm if (raw_asm and raw_asm.strip()) else (
            "reset:\n"
            "    sbi 0x04, 5 ; 0x0000\n"
            "    sbi 0x05, 5 ; 0x0002\n"
            "    rjmp reset  ; 0x0004\n"
        )
        sa_db = AnalysisDB.from_dict(db.to_dict())
        sa_rep = StaticAnalysisPipeline().run(
            sa_asm,
            sa_db,
            mcu_type=mcu,
            board_id=resolved_bid,
            f_cpu=f_cpu,
            toolchain_bin_dir=(tc.avr_gcc.parent if tc.avr_gcc else None),
            clear_previous_auto=True,
        )
        sa_compact = sa_db.render_annotated_asm(sa_asm[:10000], verbosity="compact", substitute_operands=False)
        sa_verbose = sa_db.render_annotated_asm(sa_asm[:10000], verbosity="verbose", substitute_operands=True)
        sa_skel = generate_c_skeleton(sa_db, mcu_type=mcu, f_cpu=f_cpu, board_id=resolved_bid)
        sa_ok = (not sa_rep.cancelled) and isinstance(sa_compact, str) and isinstance(sa_verbose, str) and "avr/io.h" in sa_skel
        sa_detail = (
            f"SFR={sa_rep.sfr_hits} (масок={sa_rep.sfr_masks_decoded}), "
            f"ф-ций={sa_rep.functions_renamed}, сиг={sa_rep.signatures_matched}, "
            f"прото={sa_rep.prototypes_inferred}, switch={sa_rep.switches_found}, "
            f"struct={sa_rep.structs_found}, PROGMEM={sa_rep.progmem_tables_found}, "
            f"Xrefs={sa_rep.xrefs_total}, находок={sa_rep.findings_added}, скелет={len(sa_skel)} Б"
        )
    except Exception as exc:
        sa_ok = False
        sa_detail = str(exc)[:260]
    rep.record(
        sec4,
        "4b. Статический автоанализ (без AI) + C-скелет",
        "PASS" if sa_ok else "FAIL",
        sa_detail,
        time.monotonic() - t0,
    )

    # ------------------------------------------------------------------
    # 5. Компиляция C++ (avr-g++) и проверка безопасности / бутлоадера
    # ------------------------------------------------------------------
    sec5 = f"[{label}] 5. Компиляция C++ и защита бутлоадера"
    rep.section(sec5)

    bad_checks = [
        check_cpp_safety('#include "/etc/passwd"\nint main(){}\n'),
        check_cpp_safety('#include "../secret.h"\nint main(){}\n'),
        check_cpp_safety('int main(){ __asm__(".incbin \\"a\\""); }\n'),
    ]
    rep.record(
        sec5,
        "Защита check_cpp_safety (опасные директивы)",
        "PASS" if all(bad_checks) else "FAIL",
        f"заблокировано {sum(1 for x in bad_checks if x)}/3",
    )

    # Реальная сборка Blink с правильным LED-пином и F_CPU
    if mcu in ("atmega2560", "atmega1280"):
        led_ddr, led_port, led_pin = "DDRB", "PORTB", "PB7"  # D13 на Mega
    else:
        led_ddr, led_port, led_pin = "DDRB", "PORTB", "PB5"  # D13 на Uno/Nano
    blink_cpp = BLINK_CPP_TEMPLATE.format(ddr=led_ddr, port=led_port, pin=led_pin)
    pm.save_reconstructed_cpp(blink_cpp)
    blink_hex = proj_dir / "reconstructed_src" / "reconstructed.hex"
    compiler = CppCompiler(toolchain=tc)
    blink_built = False

    if not compiler.check_tools():
        rep.record(sec5, "Компиляция C++ Blink (avr-g++)", "FAIL", "avr-g++ / avr-gcc не найден")
    else:
        t0 = time.monotonic()
        comp_res = compiler.compile_cpp(blink_cpp, blink_hex, mcu_type=mcu, f_cpu=f_cpu)
        dt = time.monotonic() - t0
        if comp_res.get("success") and blink_hex.is_file():
            blink_built = True
            ih_b, _ = load_intel_hex(blink_hex)
            rep.record(
                sec5,
                f"Компиляция C++ Blink (-mmcu={mcu} -DF_CPU={f_cpu}UL)",
                "PASS",
                f"собрано {len(ih_b)} Б ({blink_hex.name})",
                dt,
            )
            # Проверка безопасности бутлоадера на Blink
            safe_b = check_firmware_bootloader_safety(blink_hex, mcu, bootloader_size=bl_size, programmer=programmer)
            rep.record(
                sec5,
                "Проверка бутлоадера на Blink (должна пройти)",
                "PASS" if (safe_b.get("ok") and not safe_b.get("overlaps_bootloader")) else "FAIL",
                f"used={safe_b.get('used_bytes')} / app_limit={safe_b.get('app_limit')}",
            )
        else:
            rep.record(sec5, "Компиляция C++ Blink (avr-g++)", "FAIL", str(comp_res.get("error", ""))[:240], dt)

    # Проверка блокировки файла, залезающего в бутлоадер
    if bl_size > 0:
        bad_bl_hex = board_dir / "bad_overlaps_bootloader.hex"
        ih_bad = IntelHex()
        ih_bad[0] = 0x0C
        ih_bad[int(prof["flash_size"]) - 16] = 0x94
        ih_bad.write_hex_file(str(bad_bl_hex))
        blk = hw.flash_firmware(
            port, bad_bl_hex, mcu_type=mcu, programmer=programmer, baudrate=baudrate,
            bootloader_size=bl_size, allow_bootloader_overwrite=False,
        )
        rep.record(
            sec5,
            "Блокировка перезаписи бутлоадера",
            "PASS" if (not blk.get("success") and blk.get("overlaps_bootloader")) else "FAIL",
            "запись отклонена до запуска avrdude" if blk.get("overlaps_bootloader") else str(blk.get("error", "")),
        )

    # Проверка simavr (если есть)
    if tc.simavr is not None and tc.simavr.is_file() and blink_built:
        t0 = time.monotonic()
        verifier = BehavioralVerifier(EmulatorEngine(toolchain=tc))
        v_res = verifier.verify_io_equivalence(saved_fw, blink_hex, mcu_type=mcu)
        rep.record(
            sec5,
            "Поведенческий верификатор (simavr)",
            "PASS" if not v_res.get("is_mock") else "WARN",
            f"match={v_res.get('match_percent')}% ({v_res.get('reason', 'OK')})",
            time.monotonic() - t0,
        )
    else:
        rep.record(sec5, "Поведенческий верификатор (simavr)", "SKIP", "simavr не установлен")

    # ------------------------------------------------------------------
    # 6. Внутренний AI-агент (на реальных данных, мок LLM; --live-ai опц.)
    # ------------------------------------------------------------------
    sec6 = f"[{label}] 6. Внутренний AI-агент и AIOrchestrator"
    rep.section(sec6)

    t0 = time.monotonic()
    target_addr = first_fn.address_hex
    step_calls = iter([
        _native_resp(tool_calls=[
            {"name": "list_functions", "arguments": {"limit": 5}},
            {"name": "list_strings", "arguments": {"limit": 5}},
            {"name": "read_bytes", "arguments": {"address": hex(first_addr), "length": 16, "encoding": "u16le"}},
            {"name": "rename_function", "arguments": {"address": target_addr, "new_name": "agent_entry_check", "rationale": "vector check", "confidence": 0.9}},
        ]),
        _native_resp(content="Инспекция завершена."),
        _native_resp(content="Второй ход с памятью диалога."),
    ])
    mock_orch = AIOrchestrator(api_key="sk-test", provider="openai", model_name="gpt-4o-mini")
    agent = FirmwareAgent(mock_orch, mode="native_tools", completion_fn=lambda **_kw: next(step_calls))
    work_db = AnalysisDB.from_dict(db.to_dict())
    r1 = agent.run("Проверь прошивку", db=work_db, raw_asm=raw_asm[:4000], mcu_type=mcu, inspector=inspector)
    r2 = agent.run("Подытожь", db=work_db, raw_asm=raw_asm[:4000], mcu_type=mcu, inspector=inspector, conversation_history=r1.updated_history, read_only=True)
    app_info = apply_proposed_changes(db, r1.proposed_changes, target_layer="user")
    ag_ok = (
        r1.success
        and r2.success
        and len(r1.proposed_changes) == 1
        and len(r2.updated_history) == 4
        and app_info["applied"] == 1
        and db.resolve_function_name(first_fn.address)["name"] == "agent_entry_check"
    )
    db.undo()
    pm.save_analysis_db(db)
    rep.record(
        sec6,
        "FirmwareAgent (list_strings, read_bytes, память, review/apply)",
        "PASS" if ag_ok else "FAIL",
        f"tool_calls={len(r1.tool_calls)}, proposed={len(r1.proposed_changes)}, history={len(r2.updated_history)}",
        time.monotonic() - t0,
    )

    avr_guide = get_arch_cpp_guidelines("avr", prof["name"])
    rep.record(
        sec6,
        "AIOrchestrator AVR guidelines",
        "PASS" if "<avr/io.h>" in avr_guide else "FAIL",
        "<avr/io.h> активен для AVR",
    )

    if args.live_ai:
        t0 = time.monotonic()
        try:
            prov = str(config.get("ai_provider", "openai")).strip().lower()
            key = None if prov == "ollama" else (config.get(f"{prov}_api_key") or None)
            live_orch = AIOrchestrator(
                api_key=key,
                model_name=str(config.get("ai_model", "gpt-4o-mini")),
                custom_api_base=config.get("custom_api_base") or None,
                provider=prov,
                local_only=bool(config.get("local_only", False)),
                timeout=45.0,
            )
            live_agent = FirmwareAgent(live_orch, max_steps=4, mode=str(config.get("agent_mode", "auto")))  # type: ignore[arg-type]
            lr = live_agent.run(
                "Кратко назови МК и количество строк (list_strings) и функций (list_functions).",
                db=AnalysisDB.from_dict(db.to_dict()),
                raw_asm=raw_asm[:4000],
                mcu_type=mcu,
                read_only=True,
                inspector=inspector,
            )
            rep.record(
                sec6,
                f"Живой AI-запрос ({prov}/{config.get('ai_model')})",
                "PASS" if lr.success else "WARN",
                (lr.final_answer[:120] if lr.success else lr.error[:160]),
                time.monotonic() - t0,
            )
        except Exception as exc:
            rep.record(sec6, "Живой AI-запрос", "WARN", str(exc)[:180], time.monotonic() - t0)
    else:
        rep.record(sec6, "Живой AI-запрос", "SKIP", "включается флагом --live-ai")

    # ------------------------------------------------------------------
    # 7. Git-трекинг проекта
    # ------------------------------------------------------------------
    sec7 = f"[{label}] 7. Git-трекинг проекта"
    rep.section(sec7)

    if not ProjectGitTracker.is_git_installed():
        rep.record(sec7, "ProjectGitTracker", "SKIP", "git не установлен")
    else:
        t0 = time.monotonic()
        gt = ProjectGitTracker(proj_dir)
        init_r = gt.init_repo()
        commits1 = gt.log()
        files1 = gt.list_commit_files(commits1[0].hash) if commits1 else []
        no_backup = not any(f.startswith("backup/") for f in files1)
        if not asm_out.is_file():
            pm.save_disasm("; placeholder\nnop\n")
            gt.commit("Add asm")
            commits1 = gt.log()
        before_txt = asm_out.read_text(encoding="utf-8", errors="replace")
        asm_out.write_text("; git diff marker\n" + before_txt, encoding="utf-8")
        c2 = gt.commit("Test git edit")
        diff_txt = gt.show_commit_diff(gt.log()[0].hash) if gt.log() else ""
        backup_blocked = False
        try:
            gt.restore_file(commits1[0].hash, f"backup/{saved_fw.name}")
        except PermissionError:
            backup_blocked = True
        gt.restore_file(commits1[0].hash, "disasm/firmware.asm")
        restored_ok = asm_out.read_text(encoding="utf-8", errors="replace") == before_txt
        git_ok = bool(init_r.get("success") and no_backup and c2.get("committed") and "git diff marker" in diff_txt and backup_blocked and restored_ok)
        rep.record(
            sec7,
            "Git init / backup guard / commit / diff / restore",
            "PASS" if git_ok else "FAIL",
            f"коммитов={len(gt.log())}, backup_исключён={no_backup}, откат={restored_ok}",
            time.monotonic() - t0,
        )

    # ------------------------------------------------------------------
    # 8. Живой Serial-терминал (UART)
    # ------------------------------------------------------------------
    sec8 = f"[{label}] 8. Serial-терминал (UART)"
    rep.section(sec8)

    if args.mock:
        rep.record(sec8, "Открытие/закрытие COM-порта", "SKIP", "режим --mock")
    elif is_usb_programmer(programmer) or port.lower() == "usb":
        rep.record(sec8, "Открытие/закрытие COM-порта", "SKIP", f"USB-программатор ({programmer})")
    elif qapp is None:
        rep.record(sec8, "Открытие/закрытие COM-порта", "SKIP", "PySide6 недоступен")
    else:
        from core.terminal.serial_client import SerialClient, SerialConfig
        time.sleep(0.35)
        for test_baud, is_strict in ((9600, True), (115200, True), (300, False), (1_000_000, False)):
            t0 = time.monotonic()
            client = SerialClient()
            ok, err = client.open_port(SerialConfig(port=port, baudrate=test_baud, timeout=0.1))
            rx_buf = bytearray()
            if ok:
                client.data_received.connect(lambda b, buf=rx_buf: buf.extend(b))
                time.sleep(0.12)
                qapp.processEvents()
                client.close_port()
                time.sleep(0.15)
                rep.record(sec8, f"UART {test_baud} бод", "PASS", f"открыт/закрыт (принято {len(rx_buf)} Б)", time.monotonic() - t0)
            else:
                rep.record(
                    sec8,
                    f"UART {test_baud} бод",
                    "FAIL" if is_strict else "WARN",
                    str(err)[:160],
                    time.monotonic() - t0,
                )

    # ------------------------------------------------------------------
    # 9. GUI smoke-тест (offscreen) на реальных данных проекта
    # ------------------------------------------------------------------
    sec9 = f"[{label}] 9. GUI (offscreen) на реальном проекте"
    rep.section(sec9)

    if args.no_gui or qapp is None:
        rep.record(sec9, "MainWindow и диалоги", "SKIP", "отключено или нет PySide6")
    else:
        t0 = time.monotonic()
        orig_cfg_path, orig_cfg_data = config.config_path, dict(config.settings)
        try:
            config.config_path = board_dir / "gui_settings.json"
            config.settings = dict(orig_cfg_data)
            config.update({"language": "ru", "theme": "dark"})

            from gui.main_window import MainWindow
            from gui.widgets.dump_mcu_dialog import DumpMcuDialog
            from gui.widgets.flash_mcu_dialog import FlashMcuDialog

            win = MainWindow(toolchain=tc, workspace_dir=ws_dir)
            with patch("gui.main_window.QFileDialog.getExistingDirectory", return_value=str(proj_dir)):
                win.action_open_project()

            win.chk_overlay.setChecked(True)
            qapp.processEvents()
            win.chk_overlay.setChecked(False)
            win.hex_entropy_widget.goto_address(first_addr)
            win.left_tabs.setCurrentIndex(1)
            win.left_tabs.setCurrentIndex(2)
            win.left_tabs.setCurrentIndex(3)
            win.ai_dock.tabs.setCurrentIndex(2)
            win.ai_dock.tabs.setCurrentIndex(3)
            win.action_open_git_window()
            qapp.processEvents()
            win.git_window.hide()

            config.update({"language": "en", "theme": "light"})
            win.apply_theme()
            win.retranslate_ui()
            config.update({"language": "ru", "theme": "dark"})
            win.apply_theme()
            win.retranslate_ui()

            dd = DumpMcuDialog(win, default_mcu=mcu, default_board=resolved_bid, avrdude_found=has_avrdude)
            dd_ok = dd.get_params()["mcu_type"] == mcu and dd.baud_combo.itemText(0) == "300" and dd.baud_combo.itemText(dd.baud_combo.count() - 1) == "1000000"
            dd.close()

            cands = [("Blink", blink_hex)] if blink_built else []
            fd = FlashMcuDialog(win, default_mcu=mcu, default_board=resolved_bid, avrdude_found=has_avrdude, candidates=cands, confirm_before_accept=False)
            fd_ok = fd.get_params()["mcu_type"] == mcu and (not blink_built or "✓" in fd.safety_label.text())
            fd.close()

            win_ok = (
                win.current_mcu == mcu
                and win.current_f_cpu == f_cpu
                and win.binary_inspector is not None
                and win.left_tabs.count() == 4
                and win.ai_dock.tabs.count() == 4
                and win.git_window is not None
                and dd_ok
                and fd_ok
            )
            strings_rows = win.strings_widget.tree.topLevelItemCount()
            win.close()
            win.deleteLater()
            dd.deleteLater()
            fd.deleteLater()
            qapp.processEvents()
            rep.record(
                sec9,
                "MainWindow + Strings/Hex/Git + Dump/Flash диалоги + темы/язык",
                "PASS" if win_ok else "FAIL",
                f"strings_rows={strings_rows}",
                time.monotonic() - t0,
            )
        except Exception as exc:
            rep.record(sec9, "MainWindow и диалоги", "FAIL", f"{exc}", time.monotonic() - t0)
        finally:
            config.config_path = orig_cfg_path
            config.settings = orig_cfg_data

    # ------------------------------------------------------------------
    # 10. (ОПЦИОНАЛЬНО) Реальная запись Flash + проверка + откат оригинала
    # ------------------------------------------------------------------
    sec10 = f"[{label}] 10. Запись Flash и откат оригинала"
    rep.section(sec10)

    if not args.allow_flash:
        rep.record(sec10, "Прошивка и откат", "SKIP", "режим read-only (добавьте --allow-flash для теста записи)")
    elif not blink_built:
        rep.record(sec10, "Прошивка и откат", "FAIL", "Blink не скомпилирован — нечего безопасно записывать")
    else:
        app_limit = int(prof["flash_size"]) - bl_size
        ih_bl_size, _ = load_intel_hex(blink_hex)
        bl_end_est = (ih_bl_size.maxaddr() + 1) if len(ih_bl_size) else 0
        orig_app_hex = board_dir / "orig_app_only.hex"
        trim_info = _trim_hex_to_app_limit(saved_fw, orig_app_hex, app_limit, min_cover=bl_end_est)
        rep.record(
            sec10,
            "Подготовка образа для отката (ниже бутлоадера)",
            "PASS",
            f"{trim_info['kept_bytes']} Б (до 0x{trim_info['max_addr']:X}, значимых {trim_info['non_ff_bytes']} Б)",
        )

        # Проверяем, что orig_app_hex точно не перекрывает бутлоадер
        s_orig = check_firmware_bootloader_safety(orig_app_hex, mcu, bootloader_size=bl_size, programmer=programmer)
        if not s_orig.get("ok") or s_orig.get("overlaps_bootloader"):
            rep.record(sec10, "Проверка образа отката", "FAIL", str(s_orig.get("error") or s_orig.get("warning")))
        else:
            flashed_blink = False
            try:
                if not args.mock and mcu in ("atmega2560", "atmega1280"):
                    print("    ... на Mega 2560 цикл запись + дамп + откат займёт ~2–3 минуты, подождите...")
                time.sleep(0.3 if not args.mock else 0.0)
                t0 = time.monotonic()
                fw_res = hw.flash_firmware(
                    port=port,
                    firmware_path=blink_hex,
                    mcu_type=mcu,
                    programmer=programmer,
                    baudrate=baudrate,
                    verify=True,
                    disable_auto_erase=bool(preset.get("disable_auto_erase", True)),
                    bootloader_size=bl_size,
                    allow_bootloader_overwrite=False,
                    resolved_port=resolved_port,
                )
                dt = time.monotonic() - t0
                if fw_res.get("success"):
                    flashed_blink = True
                    rep.record(sec10, "Запись тестового Blink (verify=True)", "PASS", f"записано {fw_res.get('bytes_written')} Б", dt)
                else:
                    rep.record(sec10, "Запись тестового Blink (verify=True)", "FAIL", str(fw_res.get("error", ""))[:240], dt)

                if flashed_blink:
                    time.sleep(0.4 if not args.mock else 0.0)
                    t0 = time.monotonic()
                    check_blink_dump = board_dir / "after_blink_dump.hex"
                    db_res = hw.dump_flash(
                        port=port, output_path=check_blink_dump, mcu_type=mcu,
                        programmer=programmer, baudrate=baudrate, resolved_port=resolved_port,
                    )
                    dt = time.monotonic() - t0
                    if db_res.get("success"):
                        ih_bl, _ = load_intel_hex(blink_hex)
                        bl_end = ih_bl.maxaddr() + 1
                        ok_cmp, nd, diffs = _compare_hex_prefix(check_blink_dump, blink_hex, bl_end)
                        rep.record(
                            sec10,
                            "Контрольное чтение Blink из Flash",
                            "PASS" if ok_cmp else "FAIL",
                            f"совпало 0x0000..0x{bl_end:04X}" if ok_cmp else f"расхождений {nd}: {'; '.join(diffs)}",
                            dt,
                        )
                    else:
                        rep.record(sec10, "Контрольное чтение Blink из Flash", "FAIL", str(db_res.get("error", ""))[:220], dt)
            finally:
                if flashed_blink:
                    time.sleep(0.4 if not args.mock else 0.0)
                    t0 = time.monotonic()
                    rest_res = hw.flash_firmware(
                        port=port,
                        firmware_path=orig_app_hex,
                        mcu_type=mcu,
                        programmer=programmer,
                        baudrate=baudrate,
                        verify=True,
                        disable_auto_erase=bool(preset.get("disable_auto_erase", True)),
                        bootloader_size=bl_size,
                        allow_bootloader_overwrite=False,
                        resolved_port=resolved_port,
                    )
                    dt = time.monotonic() - t0
                    if rest_res.get("success"):
                        rep.record(sec10, "Откат исходной прошивки (verify=True)", "PASS", f"восстановлено {rest_res.get('bytes_written')} Б", dt)
                        time.sleep(0.4 if not args.mock else 0.0)
                        t0 = time.monotonic()
                        after_rest = board_dir / "after_restore_dump.hex"
                        rr = hw.dump_flash(
                            port=port, output_path=after_rest, mcu_type=mcu,
                            programmer=programmer, baudrate=baudrate, resolved_port=resolved_port,
                        )
                        if rr.get("success"):
                            orig_end = int(trim_info.get("orig_max_addr", trim_info["max_addr"]))
                            cmp_end = max(orig_end, 1) if orig_end > 0 else trim_info["max_addr"]
                            ok_r, nd_r, diffs_r = _compare_hex_prefix(after_rest, orig_app_hex, cmp_end)
                            ok_tail, nd_tail, _ = (
                                _compare_hex_prefix(after_rest, orig_app_hex, trim_info["max_addr"])
                                if trim_info["max_addr"] > cmp_end
                                else (True, 0, [])
                            )
                            if orig_end == 0:
                                rep.record(
                                    sec10,
                                    "Сверка восстановленной прошивки с оригиналом",
                                    "PASS" if ok_r else "WARN",
                                    "область приложения была пустой (0xFF)"
                                    + ("" if ok_r else f"; бутлоадер с -D пропустил очистку 0xFF ({nd_r} Б Blink)"),
                                    time.monotonic() - t0,
                                )
                            elif ok_r and not ok_tail:
                                rep.record(
                                    sec10,
                                    "Сверка восстановленной прошивки с оригиналом",
                                    "WARN",
                                    f"исходная прошивка 0x0000..0x{orig_end:04X} восстановлена на 100%, но за ней осталось {nd_tail} Б хвоста Blink (из-за -D на 0xFF-странице)",
                                    time.monotonic() - t0,
                                )
                            else:
                                rep.record(
                                    sec10,
                                    "Сверка восстановленной прошивки с оригиналом",
                                    "PASS" if ok_r else "FAIL",
                                    f"100% совпадение 0x0000..0x{orig_end:04X}" if ok_r else f"расхождений {nd_r}: {'; '.join(diffs_r)}",
                                    time.monotonic() - t0,
                                )
                        else:
                            rep.record(sec10, "Сверка восстановленной прошивки", "WARN", str(rr.get("error", ""))[:200], time.monotonic() - t0)
                    else:
                        rep.record(sec10, "Откат исходной прошивки", "FAIL", str(rest_res.get("error", ""))[:260], dt)
                        print(_c(
                            f"\n  !!! ВНИМАНИЕ: НЕ УДАЛОСЬ АВТОМАТИЧЕСКИ ВОССТАНОВИТЬ ПРОШИВКУ {label} !!!\n"
                            f"  Ваш оригинал (Read-Only): {saved_fw}\n"
                            f"  Образ для ручного отката: {orig_app_hex}\n"
                            f"  Команда avrdude:\n"
                            f'    "{hw.avrdude_path}" -p {prof["avrdude_part"]} -c {programmer} '
                            f'-P {resolved_port} -b {baudrate} -D -U "flash:w:{orig_app_hex}:i"\n',
                            "31;1",
                        ))

    return rep.counts()["FAIL"] == fail_before


# ---------------------------------------------------------------------------
# Интерактивный мастер (если запущено без аргументов)
# ---------------------------------------------------------------------------

def _prompt_port(prompt_text: str) -> str:
    ports = HardwareManager.list_serial_ports()
    if ports:
        print("\nДоступные COM-порты:")
        for idx, p in enumerate(ports, start=1):
            star = " ★" if p.get("is_arduino") else ""
            print(f"  {idx}) {p['port']} — {p.get('description', '')}{star}")
        raw = input(f"{prompt_text} (номер 1..{len(ports)} или имя COMx): ").strip()
        if raw.isdigit() and 1 <= int(raw) <= len(ports):
            return str(ports[int(raw) - 1]["port"])
        return raw
    return input(f"{prompt_text} (например COM3 или usb): ").strip()


def _interactive_targets(args: argparse.Namespace) -> list[dict[str, Any]]:
    print("\nВыберите, что проверить:")
    print("  1) Arduino Nano (автоопределение New / Old Bootloader / 168P / 328PB)")
    print("  2) Arduino Mega 2560")
    print("  3) Обе платы (Nano + Mega 2560)")
    print("  4) Самопроверка скрипта без плат (--mock)")
    choice = input("Ваш выбор [1-4]: ").strip()
    if choice == "4":
        args.mock = True
        return [
            {"label": "Arduino Nano (MOCK)", "kind": "nano", "port": "COM99", "preset": "auto", "pause": False},
            {"label": "Arduino Mega 2560 (MOCK)", "kind": "mega", "port": "COM98", "preset": "mega_2560", "pause": False},
        ]
    targets: list[dict[str, Any]] = []
    if choice in ("1", "3"):
        p_nano = _prompt_port("Порт Arduino Nano")
        if p_nano:
            targets.append({"label": "Arduino Nano", "kind": "nano", "port": p_nano, "preset": args.nano_preset, "pause": False})
    if choice in ("2", "3"):
        if choice == "3":
            same_cable = input("Mega 2560 уже подключена одновременно с Nano? [y/N]: ").strip().lower()
            if same_cable != "y":
                targets.append({"label": "Arduino Mega 2560", "kind": "mega", "port": "__PROMPT__", "preset": "mega_2560", "pause": True})
            else:
                p_mega = _prompt_port("Порт Arduino Mega 2560")
                if p_mega:
                    targets.append({"label": "Arduino Mega 2560", "kind": "mega", "port": p_mega, "preset": "mega_2560", "pause": False})
        else:
            p_mega = _prompt_port("Порт Arduino Mega 2560")
            if p_mega:
                targets.append({"label": "Arduino Mega 2560", "kind": "mega", "port": p_mega, "preset": "mega_2560", "pause": False})

    if targets and not args.allow_flash:
        ans = input("\nРазрешить тест ЗАПИСИ Blink + автоматический откат оригинала? [y/N]: ").strip().lower()
        if ans == "y":
            args.allow_flash = True
    return targets


# ---------------------------------------------------------------------------
# Mock-обвязка для самопроверки скрипта без реального железа (--mock)
# ---------------------------------------------------------------------------

def _run_with_mock_hardware(rep: TestReporter, targets: list[dict[str, Any]], work_root: Path, args: argparse.Namespace) -> int:
    fake_bin = work_root / "_mock_bin"
    fake_bin.mkdir(parents=True, exist_ok=True)
    tools = {}
    for name in ("avr-gcc", "avr-g++", "avr-as", "avr-objdump", "avr-objcopy", "avr-ld", "avrdude"):
        p = fake_bin / name
        p.write_text("#!/bin/sh\necho 'mock-tool 1.0'\n", encoding="utf-8")
        p.chmod(0o755)
        tools[name] = p
    fake_conf = fake_bin / "avrdude.conf"
    fake_conf.write_text("# mock\n", encoding="utf-8")
    fake_tc = ToolchainPaths(
        avr_gcc=tools["avr-gcc"],
        avr_gpp=tools["avr-g++"],
        avr_as=tools["avr-as"],
        avr_objdump=tools["avr-objdump"],
        avr_objcopy=tools["avr-objcopy"],
        avr_ld=tools["avr-ld"],
        avrdude=tools["avrdude"],
        avrdude_conf=fake_conf,
    )

    def _make_sample_image(flash_size: int) -> IntelHex:
        ih = IntelHex()
        ih.puts(0x0000, b"\x0c\x94\x34\x00" + b"\x0c\x94\x51\x00" * 15)
        ih.puts(0x0068, b"MOCK_FW_V1.0\x00")
        ih.puts(0x0080, b"\x08\x95" * 16)
        ih[flash_size - 2] = 0xAA  # имитирует область бутлоадера в конце Flash
        return ih

    board_mem: dict[str, IntelHex] = {
        "COM99": _make_sample_image(32 * 1024),
        "COM98": _make_sample_image(256 * 1024),
    }

    real_subprocess_run = subprocess.run

    def fake_hw_run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        exe = Path(str(cmd[0])).name.lower() if cmd else ""
        if "avrdude" not in exe:
            if exe in ("avr-gcc", "avr-g++", "avr-as", "avr-objdump", "avr-objcopy", "avr-ld"):
                return subprocess.CompletedProcess(cmd, 0, f"{exe} (mock) 1.0\n", "")
            return real_subprocess_run(cmd, **kw)
        if any(a in ("--version", "-v") for a in cmd[1:]) and "-U" not in cmd:
            return subprocess.CompletedProcess(cmd, 0, "avrdude (mock) 7.3\n", "")
        port = cmd[cmd.index("-P") + 1] if "-P" in cmd else "COM99"
        baud = cmd[cmd.index("-b") + 1] if "-b" in cmd else "115200"
        # Имитируем Nano Old Bootloader на COM99 (отвечает только на 57600!)
        if port == "COM99" and baud == "115200":
            return subprocess.CompletedProcess(cmd, 1, "", "avrdude: stk500_getsync(): not in sync")
        mem = board_mem.setdefault(port, _make_sample_image(32 * 1024))
        for i, tok in enumerate(cmd):
            if tok == "-U" and i + 1 < len(cmd):
                spec = cmd[i + 1]
                area, _, rest = spec.partition(":")
                op = rest[0]
                fpath = rest[2:].rsplit(":", 1)[0]
                if op == "r":
                    if area in ("lock", "lfuse", "hfuse", "efuse"):
                        Path(fpath).write_text("0x00\n" if area == "lock" else "0xff\n", encoding="utf-8")
                    elif area == "flash":
                        mem.write_hex_file(fpath)
                    elif area == "eeprom":
                        ee = IntelHex()
                        ee.puts(0, b"CFG\x00" + b"\xff" * 60)
                        ee.write_hex_file(fpath)
                elif op == "w" and area == "flash":
                    incoming, _ = load_intel_hex(Path(fpath))
                    for k, v in incoming.todict().items():
                        if isinstance(k, int):
                            mem[k] = v
        return subprocess.CompletedProcess(cmd, 0, "ok", "")

    def fake_round_trip(_self: Any, orig: Any, asm_out: Any, reasm_out: Any, mcu_type: str = "atmega328p") -> dict[str, Any]:
        asm_text = "; mock disasm\n.text\n__vectors:\n    jmp 0x0068\nsub_0068:\n    ret\n"
        Path(asm_out).parent.mkdir(parents=True, exist_ok=True)
        Path(asm_out).write_text(asm_text, encoding="utf-8")
        shutil.copyfile(orig, reasm_out)
        ver = BinaryVerifier.compare_files(orig, reasm_out)
        return {
            "success": True,
            "is_verified": ver["is_exact_match"],
            "disassembly": {
                "asm_text": asm_text,
                "functions": [{"name": "sub_0068", "address": 0x0068, "address_hex": "0x0068"}],
                "vector_table": [{"address": 0, "name": "RESET"}],
                "segments": [],
            },
            "verification": ver,
        }

    def fake_verify_asm(_self: Any, orig: Any, _asm: Any, reasm_out: Any, **_kw: Any) -> dict[str, Any]:
        shutil.copyfile(orig, reasm_out)
        return {"success": True, "verification": BinaryVerifier.compare_files(orig, reasm_out)}

    def fake_compile(_self: Any, _code: str, out_hex: Path, **_kw: Any) -> dict[str, Any]:
        Path(out_hex).parent.mkdir(parents=True, exist_ok=True)
        ih = IntelHex()
        ih.puts(0, b"\x0c\x94\x20\x00" + b"\x00\x00" * 30)
        ih.write_hex_file(str(out_hex))
        return {"success": True, "hex_path": str(out_hex)}

    with patch.object(ToolchainFinder, "find_all_tools", return_value=fake_tc), \
         patch.object(HardwareManager, "list_serial_ports", return_value=[
             {"port": "COM99", "description": "USB-SERIAL CH340", "hwid": "USB", "is_arduino": True},
             {"port": "COM98", "description": "Arduino Mega 2560", "hwid": "USB", "is_arduino": True},
         ]), \
         patch("core.hardware_manager.subprocess.run", side_effect=fake_hw_run), \
         patch.object(AVRBackend, "round_trip_verify", fake_round_trip), \
         patch.object(AVRBackend, "verify_asm_file", fake_verify_asm), \
         patch.object(CppCompiler, "compile_cpp", fake_compile):
        tc, qapp = check_environment(rep, args.toolchain_dir)
        all_ok = True
        for t in targets:
            ok = run_board_suite(
                rep,
                label=t["label"],
                board_kind=t["kind"],
                port=t["port"],
                preset_id=t["preset"],
                explicit_baud=args.baud,
                explicit_prog=args.programmer,
                tc=tc,
                work_root=work_root,
                qapp=qapp,
                args=args,
            )
            all_ok = all_ok and ok
        return 0 if (all_ok and rep.counts()["FAIL"] == 0) else 1


# ---------------------------------------------------------------------------
# Точка входа
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Автоматическая проверка MCU Reconstruction IDE на реальных Arduino Nano и Mega 2560."
    )
    p.add_argument("--nano", metavar="PORT", help="COM-порт Arduino Nano (например COM3 или /dev/ttyUSB0)")
    p.add_argument(
        "--nano-preset",
        default="auto",
        choices=["auto", "nano_new", "nano_old", "nano_168", "nano_328pb"],
        help="Пресет Nano (по умолчанию auto: перебор New -> Old -> 168P -> 328PB)",
    )
    p.add_argument("--mega", metavar="PORT", help="COM-порт Arduino Mega 2560 (например COM4 или /dev/ttyACM0)")
    p.add_argument("--board", metavar="PRESET", help="Проверить любую другую плату из ARDUINO_BOARD_PRESETS")
    p.add_argument("--port", metavar="PORT", help="Порт для --board")
    p.add_argument("--baud", type=int, help="Переопределить скорость baudrate (300..1000000)")
    p.add_argument("--programmer", help="Переопределить программатор avrdude (напр. usbasp, stk500v1)")
    p.add_argument("--toolchain-dir", help="Папка bin с avr-gcc / avrdude (если не найдены автоматически)")
    p.add_argument("--allow-flash", action="store_true", help="Разрешить запись тестового Blink + автоматический откат оригинала")
    p.add_argument("--no-eeprom", action="store_true", help="Пропустить чтение EEPROM")
    p.add_argument("--no-gui", action="store_true", help="Пропустить offscreen GUI smoke-тест")
    p.add_argument("--live-ai", action="store_true", help="Сделать 1 реальный read-only запрос к настроенному AI")
    p.add_argument("--report", default="real_board_report", help="Базовое имя файлов отчёта (.txt и .json)")
    p.add_argument("--keep-workspace", action="store_true", help="Не удалять временную папку с дампами и проектами")
    p.add_argument("--mock", action="store_true", help="Самопроверка скрипта с имитацией Nano + Mega (без плат)")
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.baud is not None:
        validate_baudrate(args.baud)

    rep = TestReporter()
    rep.banner("MCU RECONSTRUCTION IDE — АВТОТЕСТ РЕАЛЬНЫХ ПЛАТ ARDUINO")

    targets: list[dict[str, Any]] = []
    if args.mock:
        targets = [
            {"label": "Arduino Nano (MOCK)", "kind": "nano", "port": "COM99", "preset": "auto", "pause": False},
            {"label": "Arduino Mega 2560 (MOCK)", "kind": "mega", "port": "COM98", "preset": "mega_2560", "pause": False},
        ]
    else:
        if args.nano:
            targets.append({"label": "Arduino Nano", "kind": "nano", "port": args.nano, "preset": args.nano_preset, "pause": False})
        if args.mega:
            targets.append({"label": "Arduino Mega 2560", "kind": "mega", "port": args.mega, "preset": "mega_2560", "pause": False})
        if args.board:
            if not args.port:
                parser.error("Для --board необходимо указать --port.")
            pr = get_board_preset(args.board)
            if not pr:
                parser.error(f"Неизвестный пресет '{args.board}'. Доступны: {', '.join(ARDUINO_BOARD_PRESETS)}")
            targets.append({"label": pr["name"], "kind": "custom", "port": args.port, "preset": args.board, "pause": False})
        if not targets:
            if sys.stdin.isatty():
                targets = _interactive_targets(args)
            else:
                parser.print_help()
                return 2

    if not targets:
        print("Платы не выбраны. Выход.")
        return 2

    rep.metadata["mode"] = "mock" if args.mock else ("flash+rollback" if args.allow_flash else "read-only")
    rep.metadata["targets"] = [f"{t['label']} ({t['port']})" for t in targets]

    run_stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if args.mock:
        work_root = Path(tempfile.mkdtemp(prefix="mcu_mock_verify_"))
    else:
        work_root = ROOT_DIR / "real_board_runs" / f"run_{run_stamp}"
        work_root.mkdir(parents=True, exist_ok=True)

    exit_code = 1
    try:
        if args.mock:
            exit_code = _run_with_mock_hardware(rep, targets, work_root, args)
        else:
            tc, qapp = check_environment(rep, args.toolchain_dir)
            all_ok = True
            for t in targets:
                if t.get("pause"):
                    input(f"\nПодключите {t['label']} и нажмите Enter...")
                    t["port"] = _prompt_port(f"Порт {t['label']}")
                    if not t["port"]:
                        rep.record(t["label"], "Выбор порта", "SKIP", "порт не указан")
                        continue
                ok = run_board_suite(
                    rep,
                    label=t["label"],
                    board_kind=t["kind"],
                    port=t["port"],
                    preset_id=t["preset"],
                    explicit_baud=args.baud,
                    explicit_prog=args.programmer,
                    tc=tc,
                    work_root=work_root,
                    qapp=qapp,
                    args=args,
                )
                all_ok = all_ok and ok
            exit_code = 0 if (all_ok and rep.counts()["FAIL"] == 0) else 1
    except KeyboardInterrupt:
        print(_c("\nПрервано пользователем.", "33;1"))
        exit_code = 130
    except Exception:
        traceback.print_exc()
        exit_code = 1
    finally:
        cnt = rep.counts()
        rep.banner(
            f"ИТОГ: PASS={cnt['PASS']} | WARN={cnt['WARN']} | FAIL={cnt['FAIL']} | SKIP={cnt['SKIP']}"
        )
        base = Path(args.report)
        txt_path = base.with_suffix(".txt") if base.suffix != ".txt" else base
        json_path = base.with_suffix(".json")
        rep.save(txt_path, json_path)
        print(f"Отчёты сохранены:\n  - {txt_path.resolve()}\n  - {json_path.resolve()}")

        keep = (
            args.keep_workspace
            or (not args.mock and (args.allow_flash or cnt["FAIL"] > 0))
        )
        if keep:
            print(f"Рабочая папка с бэкапами и проектами сохранена:\n  - {work_root.resolve()}")
        else:
            _rmtree_force(work_root)

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
