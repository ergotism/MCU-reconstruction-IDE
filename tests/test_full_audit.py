# tests/test_full_audit.py
"""
Комплексный аудит MCU Reconstruction IDE (БЕЗ платы).
Мгновенный вывод в консоль (без буферизации).
"""

from __future__ import annotations

import sys
import os

# Принудительное отключение буферизации вывода
os.environ["PYTHONUNBUFFERED"] = "1"
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    except Exception:
        pass

import ast
import importlib
import inspect
import json
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from unittest.mock import patch

# Поиск корня проекта
ROOT = Path(__file__).resolve()
while ROOT.parent != ROOT:
    if (ROOT / "core").is_dir():
        break
    ROOT = ROOT.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@dataclass
class Finding:
    status: str   # PASS | FAIL | VULN | WARN | SKIP
    section: str
    title: str
    detail: str = ""


FINDINGS: List[Finding] = []


def add(status: str, section: str, title: str, detail: str = "") -> None:
    FINDINGS.append(Finding(status=status, section=section, title=title, detail=detail))
    icon = {
        "PASS": "[PASS]",
        "FAIL": "[FAIL]",
        "VULN": "[VULN]",
        "WARN": "[WARN]",
        "SKIP": "[SKIP]",
    }.get(status, f"[{status}]")
    print(f"  {icon} {title}", flush=True)
    if detail and status != "PASS":
        for line in detail.strip().splitlines()[:8]:
            print(f"         {line}", flush=True)


def section(name: str) -> None:
    print(f"\n{'=' * 74}\n{name}\n{'=' * 74}", flush=True)


def make_minimal_avr_bin() -> bytes:
    """26 векторов jmp + cli + rjmp .-2 + reti."""
    vectors = bytearray()
    vectors += bytes([0x0C, 0x94, 0x34, 0x00])
    for _ in range(25):
        vectors += bytes([0x0C, 0x94, 0x36, 0x00])
    code = bytes([0xF8, 0x94, 0xFF, 0xCF, 0x18, 0x95])
    return bytes(vectors) + code


def make_intel_hex(data: bytes, base_addr: int = 0) -> str:
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        addr = base_addr + offset
        record = bytes([len(chunk), (addr >> 8) & 0xFF, addr & 0xFF, 0x00]) + chunk
        checksum = (-sum(record)) & 0xFF
        lines.append(":" + (record + bytes([checksum])).hex().upper())
    lines.append(":00000001FF")
    return "\n".join(lines) + "\n"


def iter_project_py_files(*dirs: str) -> List[Path]:
    files: List[Path] = []
    for d in dirs:
        p = ROOT / d
        if p.is_dir():
            for f in sorted(p.rglob("*.py")):
                if "__pycache__" not in f.parts:
                    files.append(f)
    return files


def file_to_module(path: Path) -> str:
    rel = path.relative_to(ROOT).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def collect_exports_from_tree(tree: ast.AST) -> Set[str]:
    exports: Set[str] = set()

    def walk_body(stmts: List[ast.stmt]) -> None:
        for st in stmts:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                exports.add(st.name)
            elif isinstance(st, ast.Assign):
                for t in st.targets:
                    if isinstance(t, ast.Name):
                        exports.add(t.id)
            elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                exports.add(st.target.id)
            elif isinstance(st, ast.ImportFrom):
                for a in st.names:
                    exports.add("*" if a.name == "*" else (a.asname or a.name))
            elif isinstance(st, (ast.If, ast.With, ast.Try)):
                walk_body(st.body)

    if isinstance(tree, ast.Module):
        walk_body(tree.body)
    return exports


def _resolve_internal_module(mod_name: str) -> Optional[Path]:
    parts = mod_name.split(".")
    cand_file = ROOT.joinpath(*parts).with_suffix(".py")
    if cand_file.is_file():
        return cand_file
    cand_pkg = ROOT.joinpath(*parts, "__init__.py")
    if cand_pkg.is_file():
        return cand_pkg
    return None


# ============================================================================
# РАЗДЕЛЫ АУДИТА
# ============================================================================

def audit_static_ast() -> None:
    section("1. Статический AST-аудит (синтаксис, импорты, Qt6, безопасность)")

    all_files = iter_project_py_files("core", "gui")
    for top in ("main.py", "build_standalone.py"):
        p = ROOT / top
        if p.is_file():
            all_files.append(p)

    trees: Dict[Path, ast.Module] = {}
    exports_cache: Dict[str, Set[str]] = {}

    for f in all_files:
        src = f.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(src, filename=str(f))
            trees[f] = tree
            mod_name = file_to_module(f)
            if mod_name:
                exports_cache[mod_name] = collect_exports_from_tree(tree)
        except SyntaxError as e:
            add("FAIL", "static", f"SyntaxError в {f.relative_to(ROOT)}:{e.lineno}", e.msg or str(e))

    add("PASS", "static", f"Синтаксис проверен во всех {len(trees)} файлах")

    broken_imports: List[str] = []
    for f, tree in trees.items():
        rel_file = f.relative_to(ROOT)
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom) or not node.module:
                continue
            if not (node.module == "core" or node.module == "gui" or node.module.startswith(("core.", "gui."))):
                continue

            mod_path = _resolve_internal_module(node.module)
            if mod_path is None:
                broken_imports.append(f"{rel_file}:{node.lineno} -> модуль '{node.module}' не найден")
                continue

            target_exports = exports_cache.get(node.module, set())
            if "*" in target_exports:
                continue

            for alias in node.names:
                if alias.name != "*" and alias.name not in target_exports:
                    sub_mod = _resolve_internal_module(f"{node.module}.{alias.name}")
                    if sub_mod is None:
                        broken_imports.append(f"{rel_file}:{node.lineno} -> '{alias.name}' отсутствует в '{node.module}'")

    if broken_imports:
        add("FAIL", "static", f"Битых внутренних импортов: {len(broken_imports)}", "\n".join(broken_imports[:12]))
    else:
        add("PASS", "static", "Все внутренние импорты core.*/gui.* корректны")


def audit_imports_and_stage_tests() -> None:
    section("2. Проверка импорта модулей core/")
    failed_mods: List[str] = []
    core_files = iter_project_py_files("core")
    for f in core_files:
        mod = file_to_module(f)
        if not mod:
            continue
        try:
            importlib.import_module(mod)
        except Exception as e:
            failed_mods.append(f"{mod}: {type(e).__name__}: {e}")

    if failed_mods:
        add("FAIL", "imports", f"Ошибки импорта в core/ ({len(failed_mods)})", "\n".join(failed_mods))
    else:
        add("PASS", "imports", f"Все {len(core_files)} модулей core/ успешно импортируются")


def audit_toolchain() -> Tuple[Optional[Path], Optional[Any]]:
    section("3. Диагностика ToolchainFinder (PATH / Arduino15)")
    try:
        from core.toolchain_finder import ToolchainFinder, check_avr_toolchain, find_avr_toolchain, find_tool
        tc_obj = ToolchainFinder.find_all_tools()
        _ = check_avr_toolchain()
        _ = find_avr_toolchain(None)
        _ = find_tool("avr-gcc")
        add("PASS", "toolchain", "Все API функции toolchain_finder доступны")
    except Exception as e:
        add("FAIL", "toolchain", "Ошибка вызова toolchain_finder", f"{type(e).__name__}: {e}")
        return None, None

    if tc_obj.is_avr_complete():
        add("PASS", "toolchain", f"AVR Toolchain найден: {tc_obj.avr_gcc}")
        return tc_obj.avr_gcc.parent, tc_obj
    else:
        add("WARN", "toolchain", "AVR Toolchain не обнаружен в PATH/Arduino15 (компиляция ASM/C++ будет отключена до установки)")
        return None, tc_obj


def audit_intel_hex_fuzzing(work_dir: Path) -> None:
    section("4. Fuzzing Intel HEX (валидный + поврежденные файлы)")
    try:
        from intelhex import IntelHex, IntelHexError
    except ImportError:
        add("FAIL", "hex_fuzz", "Библиотека intelhex не установлена (pip install intelhex)")
        return

    fw_bin = make_minimal_avr_bin()
    valid_hex = make_intel_hex(fw_bin)
    valid_path = work_dir / "valid.hex"
    valid_path.write_text(valid_hex, encoding="ascii")

    try:
        ih = IntelHex(str(valid_path))
        if ih.tobinstr() == fw_bin:
            add("PASS", "hex_fuzz", f"Валидный HEX ({len(fw_bin)} байт) прочитан без искажений")
    except Exception as e:
        add("FAIL", "hex_fuzz", "Ошибка парсинга валидного HEX", str(e))

    # Битый файл
    corrupt_hex = valid_hex.replace(":10000000", ":10000000FFFFFFFF")
    c_path = work_dir / "corrupt.hex"
    c_path.write_text(corrupt_hex, encoding="ascii")
    try:
        IntelHex(str(c_path))
        add("FAIL", "hex_fuzz", "Битый HEX не вызвал ошибку контрольной суммы!")
    except IntelHexError:
        add("PASS", "hex_fuzz", "Битый HEX успешно отклонен (IntelHexError)")
    except Exception as e:
        add("WARN", "hex_fuzz", f"Исключение на битом HEX: {type(e).__name__}: {e}")


def audit_project_and_readonly(work_dir: Path) -> None:
    section("5. Безопасность файлов: OS Read-Only и ProjectManager")
    ro_file = work_dir / "protected.hex"
    ro_file.write_text(":00000001FF\n", encoding="ascii")
    os.chmod(ro_file, stat.S_IREAD)
    try:
        with open(ro_file, "wb") as f:
            f.write(b"HACK")
        add("WARN", "readonly", "ОС разрешила запись в Read-Only файл (запуск от root/администратора)")
    except (PermissionError, OSError):
        add("PASS", "readonly", "OS Read-Only блокирует прямую перезапись файла")
    finally:
        os.chmod(ro_file, stat.S_IWRITE | stat.S_IREAD)

    try:
        from core.project_manager import ProjectManager
        add("PASS", "project_manager", "ProjectManager импортирован корректно")
    except Exception as e:
        add("FAIL", "project_manager", "Ошибка импорта ProjectManager", str(e))


def audit_emulator_and_verifier(work_dir: Path) -> None:
    section("6. Проверка эмулятора (EmulatorEngine) и BehavioralVerifier")
    try:
        from core.emulator.emulator_engine import EmulatorEngine, ExecutionResult, StimulusSequence
        from core.behavioral_verifier import BehavioralVerifier
    except Exception as e:
        add("FAIL", "emulator", "Ошибка импорта EmulatorEngine/BehavioralVerifier", str(e))
        return

    v_noarg = BehavioralVerifier()
    eng = v_noarg.emulator

    fw_a = work_dir / "fw_a.bin"
    fw_b = work_dir / "fw_b.bin"
    fw_a.write_bytes(make_minimal_avr_bin())
    fw_b.write_bytes(b"\xFF" * 128)

    stim = StimulusSequence(name="Ping", uart_inputs=[b"PING\r\n"])
    res_a = eng.run_execution(fw_a, stim)
    res_b = eng.run_execution(fw_b, stim)
    cmp_res = v_noarg.compare_executions(res_a, res_b)

    if cmp_res.get("equivalent") is True:
        add(
            "VULN",
            "emulator",
            "ЛОЖНАЯ ЭКВИВАЛЕНТНОСТЬ: эмулятор показал совпадение для двух разных бинарников!",
            "Причина: встроенный harness работает в режиме заглушки (эхо). Нужен simavr для потактового исполнения.",
        )
    elif cmp_res.get("is_mock") is True:
        add(
            "PASS",
            "emulator",
            "Эмулятор без simavr честно отклоняет проверку (нет ложной эквивалентности)",
        )
    else:
        add("PASS", "emulator", "Эмулятор корректно различает разные бинарники")


def audit_serial_client() -> None:
    section("7. Аудит SerialClient (UART / COM)")
    try:
        from core.terminal.serial_client import SerialClient, SerialConfig
        ports = SerialClient.list_available_ports()
        add("PASS", "serial", f"list_available_ports() работает (портов: {len(ports)})")
        c = SerialClient()
        if c.send_bytes(b"\x00") is False:
            add("PASS", "serial", "send_bytes() возвращает False при закрытом порте")
    except Exception as e:
        add("FAIL", "serial", "Ошибка SerialClient", str(e))


def audit_gui_headless() -> None:
    section("8. Headless GUI Smoke-тест (PySide6 offscreen)")
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
        app = QApplication.instance() or QApplication(["audit", "-platform", "offscreen"])

        from core.toolchain_finder import ToolchainPaths
        from gui.main_window import MainWindow
        from gui.widgets.ai_dock import AIDockWidget
        from gui.widgets.settings_dialog import SettingsDialog

        with tempfile.TemporaryDirectory(prefix="mcu_gui_audit_") as tmp_ws:
            win = MainWindow(toolchain=ToolchainPaths(), workspace_dir=tmp_ws)
            dock = AIDockWidget()
            dock.set_notes("<b>plain-only</b>")
            if "<b>" not in dock.ai_notes.toPlainText():
                add("FAIL", "gui", "AIDockWidget.set_notes не сохранил исходный plain text")
            elif "<b>plain-only</b>" in dock.ai_notes.toHtml():
                add("VULN", "gui", "AIDockWidget.set_notes интерпретирует HTML вместо plain text")
            else:
                add("PASS", "gui", "AIDockWidget.set_notes безопасно отображает plain text")

            dlg = SettingsDialog(win)
            dlg.close()
            win.close()
            app.processEvents()
        add("PASS", "gui", "MainWindow, SettingsDialog и AIDockWidget инициализируются и закрываются без ошибок")
    except Exception as e:
        add("FAIL", "gui", "Ошибка Headless GUI Smoke-теста", f"{type(e).__name__}: {e}")


def run_all_audits() -> int:
    FINDINGS.clear()
    work_dir = Path(tempfile.mkdtemp(prefix="mcu_audit_"))
    try:
        audit_static_ast()
        audit_imports_and_stage_tests()
        audit_toolchain()
        audit_intel_hex_fuzzing(work_dir)
        audit_project_and_readonly(work_dir)
        audit_emulator_and_verifier(work_dir)
        audit_serial_client()
        audit_gui_headless()
    finally:
        for p in work_dir.rglob("*"):
            try:
                p.chmod(0o777)
            except Exception:
                pass
        shutil.rmtree(work_dir, ignore_errors=True)

    section("ИТОГ АУДИТА")
    counts = {s: sum(1 for f in FINDINGS if f.status == s) for s in ("PASS", "WARN", "FAIL", "VULN", "SKIP")}
    print(" ", " | ".join(f"{k}: {v}" for k, v in counts.items()), flush=True)
    return 1 if (counts["FAIL"] > 0 or counts["VULN"] > 0) else 0


if __name__ == "__main__":
    sys.exit(run_all_audits())
    