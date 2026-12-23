"""Unit- и offscreen-GUI тесты для этапа 2 (P1: надёжный AVR-пайплайн и GUI)."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from intelhex import IntelHex

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.backends.avr_backend import AVRBackend
from core.cpp_compiler import CppCompiler
from core.hardware_manager import HardwareManager
from core.mcu_profiles import get_mcu_profile, parse_avr_lock_bits
from core.toolchain_finder import ToolchainFinder, ToolchainPaths


# ---------------------------------------------------------------------------
# ToolchainFinder: кэширование, custom_avrdude_path / custom_simavr_path, os.X_OK
# ---------------------------------------------------------------------------

def test_toolchain_finder_cache_and_custom_overrides(tmp_path: Path):
    ToolchainFinder.clear_cache()

    fake_avrdude = tmp_path / "my_avrdude"
    fake_avrdude.write_text("#!/bin/sh\n")
    fake_avrdude.chmod(fake_avrdude.stat().st_mode | stat.S_IXUSR)

    fake_simavr = tmp_path / "my_simavr"
    fake_simavr.write_text("#!/bin/sh\n")
    fake_simavr.chmod(fake_simavr.stat().st_mode | stat.S_IXUSR)

    non_exec = tmp_path / "not_exec_avrdude"
    non_exec.write_text("plain text")
    non_exec.chmod(0o644)

    with patch("core.toolchain_finder._get_extra_search_dirs", return_value=[tmp_path]) as mock_dirs:
        t1 = ToolchainFinder.find_all_tools(
            custom_avrdude_path=fake_avrdude,
            custom_simavr_path=fake_simavr,
        )
        t2 = ToolchainFinder.find_all_tools(
            custom_avrdude_path=str(fake_avrdude),
            custom_simavr_path=str(fake_simavr),
        )
        assert mock_dirs.call_count == 1
        assert t1 == t2
        assert t1 is not t2  # кэш отдаёт защитную копию
        assert t1.avrdude == fake_avrdude.resolve()
        assert t1.simavr == fake_simavr.resolve()

        t3 = ToolchainFinder.find_all_tools(
            custom_avrdude_path=fake_avrdude,
            custom_simavr_path=fake_simavr,
            force_refresh=True,
        )
        assert mock_dirs.call_count == 2
        assert t3 == t1

        if os.name != "nt":
            # На POSIX файл без +x игнорируется как явный override
            with patch("core.toolchain_finder.shutil.which", return_value=None):
                t4 = ToolchainFinder.find_all_tools(
                    custom_avrdude_path=non_exec,
                    force_refresh=True,
                )
                assert t4.avrdude is None

    ToolchainFinder.clear_cache()


# ---------------------------------------------------------------------------
# MCU profiles: lock bits (reserved 0x01, BLB0/BLB1) & atmega328p metadata
# ---------------------------------------------------------------------------

def test_parse_avr_lock_bits_reserved_and_blb():
    prof = get_mcu_profile("atmega328p")
    assert prof["f_cpu"] == 16_000_000
    assert prof["sram_size"] == 2048
    assert prof["has_efuse"] is True

    unlocked = parse_avr_lock_bits(0xFF)
    assert unlocked["mode"] == 1
    assert unlocked["is_read_protected"] is False
    assert unlocked["is_reserved"] is False
    assert unlocked["blb0_mode"] == 1
    assert unlocked["blb1_mode"] == 1

    # LB2:LB1 = 0b01 -> зарезервировано (не должно выдавать Mode 2/3)
    reserved = parse_avr_lock_bits(0xFD)
    assert reserved["is_reserved"] is True
    assert reserved["mode"] is None

    # Mode 2 (LB=0b10), BLB0=0b00 (Mode 3), BLB1=0b10 (Mode 2) -> 0b11_10_00_10 = 0xE2
    mixed = parse_avr_lock_bits(0xE2)
    assert mixed["mode"] == 2
    assert mixed["is_read_protected"] is False
    assert mixed["blb0_mode"] == 3
    assert mixed["blb1_mode"] == 2

    # Mode 3 (LB=0b00) -> read protected
    locked = parse_avr_lock_bits(0xFC)
    assert locked["mode"] == 3
    assert locked["is_read_protected"] is True


# ---------------------------------------------------------------------------
# HardwareManager: fuses + Optiboot 0x00 warning + invalid dump cleanup
# ---------------------------------------------------------------------------

def test_hardware_manager_fuses_and_optiboot_warning(tmp_path: Path):
    fake_avrdude = tmp_path / "avrdude"
    fake_avrdude.write_text("#!/bin/sh\n")
    fake_avrdude.chmod(0o755)
    hw = HardwareManager(avrdude_path=str(fake_avrdude))

    def fake_run(cmd, **_kwargs):
        # avrdude вызывается с -U lock:r:<path>:h / lfuse / hfuse / efuse
        for i, arg in enumerate(cmd):
            if arg == "-U" and i + 1 < len(cmd):
                spec = cmd[i + 1]
                mem, _, rest = spec.partition(":")
                if rest.startswith("r:"):
                    out_file = rest[2:].rsplit(":", 1)[0]
                    val = {"lock": "0x00\n", "lfuse": "0xff\n", "hfuse": "0xde\n", "efuse": "0xfd\n"}[mem]
                    Path(out_file).write_text(val, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    with patch("core.hardware_manager.subprocess.run", side_effect=fake_run):
        res = hw.read_mcu_security_and_fuses(
            port="COM3",
            mcu_type="atmega328p",
            programmer="arduino",
            include_fuses=True,
        )

    assert res["success"] is True
    assert res["fuses"] == {"lfuse": "0xFF", "hfuse": "0xDE", "efuse": "0xFD"}
    assert res["fuses_unverified"] is True
    assert res["security_info"]["readback_unverified"] is True
    assert res["security_info"]["is_read_protected"] is None
    assert "НЕИЗВЕСТНО" in res["security_info"]["description"]
    assert res["security_info"]["blb0_mode"] is None
    assert any("Optiboot" in w or "0x00" in w for w in res.get("warnings", []))


def test_hardware_manager_dump_flash_removes_invalid_file(tmp_path: Path):
    fake_avrdude = tmp_path / "avrdude"
    fake_avrdude.write_text("#!/bin/sh\n")
    fake_avrdude.chmod(0o755)
    hw = HardwareManager(avrdude_path=str(fake_avrdude))

    bad_dump = tmp_path / "corrupt.hex"

    def fake_run(cmd, **_kwargs):
        bad_dump.write_text("NOT_A_VALID_INTEL_HEX")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    with patch("core.hardware_manager.subprocess.run", side_effect=fake_run):
        res = hw.dump_flash(port="COM3", output_path=bad_dump)

    assert res["success"] is False
    assert not bad_dump.exists()


# ---------------------------------------------------------------------------
# CppCompiler: reuse provided ToolchainPaths without rescanning
# ---------------------------------------------------------------------------

def test_cpp_compiler_uses_passed_toolchain(tmp_path: Path):
    tc = ToolchainPaths(
        avr_gpp=tmp_path / "avr-g++",
        avr_gcc=tmp_path / "avr-gcc",
        avr_objcopy=tmp_path / "avr-objcopy",
    )
    with patch("core.cpp_compiler.find_tool") as mock_find:
        comp = CppCompiler(toolchain=tc)
        assert mock_find.call_count == 0
        assert comp.gpp_path == tc.avr_gpp
        assert comp.gcc_path == tc.avr_gcc
        assert comp.objcopy_path == tc.avr_objcopy


# ---------------------------------------------------------------------------
# AVRBackend: multi-segment Intel HEX & @section metadata + verify_asm_file
# ---------------------------------------------------------------------------

def _make_fake_toolchain(tmp_path: Path) -> ToolchainPaths:
    names = ("avr-as", "avr-objdump", "avr-objcopy", "avr-gcc", "avr-ld")
    paths = {}
    for n in names:
        p = tmp_path / n
        p.write_text("")
        paths[n.replace("-", "_")] = p
    return ToolchainPaths(**paths)


def test_avr_backend_multi_segment_hex_and_reasm(tmp_path: Path):
    # Два раздельных сегмента: приложение (0x0000..0x0004) и бутлоадер (0x7E00..0x7E04)
    ih = IntelHex()
    ih.puts(0x0000, bytes([0x00, 0x00, 0x08, 0x95]))  # nop; ret
    ih.puts(0x7E00, bytes([0x00, 0x00, 0x08, 0x95]))  # nop; ret
    hex_path = tmp_path / "app_and_boot.hex"
    ih.write_hex_file(str(hex_path))

    tc = _make_fake_toolchain(tmp_path)
    backend = AVRBackend(toolchain=tc)

    objdump_calls: list[list[str]] = []

    def fake_run(cmd, **_kwargs):
        exe = Path(cmd[0]).name
        if exe == "avr-objdump":
            objdump_calls.append(cmd)
            if "--adjust-vma=0x0" in cmd:
                out = "   0:\t00 00       \tnop\n   2:\t08 95       \tret\n"
            elif "--adjust-vma=0x7e00" in cmd:
                out = "7e00:\t00 00       \tnop\n7e02:\t08 95       \tret\n"
            else:
                raise AssertionError(f"Unexpected VMA in {cmd}")
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        if exe == "avr-objcopy":
            out_file = Path(cmd[-1])
            ih.write_hex_file(str(out_file))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    asm_out = tmp_path / "firmware.asm"
    with patch("core.backends.avr_backend.subprocess.run", side_effect=fake_run):
        disasm = backend.disassemble(hex_path, output_asm=asm_out)

    assert len(objdump_calls) == 2
    asm_text = disasm["asm_text"]
    assert "; @section .seg_0 0x0000" in asm_text
    assert "; @section .seg_1 0x7E00" in asm_text
    assert '.section .seg_0,"ax",@progbits' in asm_text
    assert '.section .seg_1,"ax",@progbits' in asm_text
    assert disasm["segments"] == [
        {"name": ".seg_0", "start": 0x0000, "end": 0x0004},
        {"name": ".seg_1", "start": 0x7E00, "end": 0x7E04},
    ]

    # Теперь пересобираем ТОЛЬКО по файлу .asm (segments=None) — должны считаться @section!
    captured_cmds: list[list[str]] = []

    def fake_run_asm(cmd, **_kwargs):
        captured_cmds.append(cmd)
        if Path(cmd[0]).name == "avr-objcopy":
            ih.write_hex_file(str(cmd[-1]))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    reasm_hex = tmp_path / "reasm.hex"
    with patch("core.backends.avr_backend.subprocess.run", side_effect=fake_run_asm):
        vres = backend.verify_asm_file(hex_path, asm_out, reasm_hex, segments=None)

    assert vres["success"] is True
    assert vres["is_verified"] is True
    ld_cmd = captured_cmds[1]
    copy_cmd = captured_cmds[2]
    assert "-Wl,--section-start=.seg_0=0x0" in ld_cmd
    assert "-Wl,--section-start=.seg_1=0x7e00" in ld_cmd
    assert ".seg_0" in copy_cmd and ".seg_1" in copy_cmd

    # Инъекция опасного имени секции через segments отклоняется
    bad = backend.assemble(asm_out, reasm_hex, segments=[{"name": ".seg_0,--script=evil", "start": 0}])
    assert bad["success"] is False


# ---------------------------------------------------------------------------
# Offscreen GUI: themes, highlighters, DumpMcuDialog, SettingsDialog, live i18n
# ---------------------------------------------------------------------------

def test_gui_themes_highlighters_and_live_i18n(tmp_path: Path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtGui import QColor, QTextDocument
    from PySide6.QtWidgets import QApplication, QMessageBox

    from core.config_manager import config
    from gui.highlighters import CppHighlighter
    from gui.main_window import MainWindow
    from gui.theme_manager import THEMES, get_editor_palette, get_theme_stylesheet
    from gui.widgets.dump_mcu_dialog import DumpMcuDialog
    from gui.widgets.settings_dialog import SettingsDialog

    app = QApplication.instance() or QApplication([])

    # Все 4 темы генерируют полные QSS и валидные палитры
    for name in THEMES:
        qss = get_theme_stylesheet(name)
        assert "QToolBar" in qss
        assert "QPushButton#dockToggleBtn" in qss
        pal = get_editor_palette(name)
        assert pal["editor_bg"].startswith("#")

    # CppHighlighter: предупреждение [SECURITY/BUG WARNING] НЕ перекрывается обычным //
    doc = QTextDocument()
    doc.setPlainText(
        "/* multiline\n"
        "   comment */\n"
        "// normal comment\n"
        "// [SECURITY/BUG WARNING] race condition\n"
        'const char* s = "hello";\n'
    )
    hl = CppHighlighter(doc, theme_name="light")
    app.processEvents()
    light_pal = get_editor_palette("light")
    warn_block = doc.findBlockByNumber(3)
    ranges = warn_block.layout().formats()
    assert any(r.format.foreground().color() == QColor(light_pal["hl_warning"]) for r in ranges)
    # Вторая строка многострочного комментария помечена как комментарий
    ml_block = doc.findBlockByNumber(1)
    assert any(r.format.foreground().color() == QColor(light_pal["hl_comment"]) for r in ml_block.layout().formats())
    # Строка переключения темы не падает
    hl.set_theme("matrix")

    # Сохраняем текущие настройки config в памяти и изолируем запись во временный файл
    orig_path = config.config_path
    orig_data = dict(config.settings)
    try:
        config.config_path = tmp_path / "settings.json"
        config.update({"language": "ru", "theme": "dark", "default_baudrate": 57600})

        win = MainWindow(toolchain=ToolchainPaths(), workspace_dir=tmp_path / "ws")
        assert win.dock_terminal.baud_combo.currentText() == "57600"
        assert "Дизассемблировать" in win.act_t_disasm.text()
        assert win.act_t_reasm is not None
        assert win.btn_toggle_terminal.objectName() == "dockToggleBtn"

        # Переключение на светлую тему и английский язык на лету
        config.update({"language": "en", "theme": "light"})
        win.apply_theme()
        win.retranslate_ui()
        assert "Disasm" in win.act_t_disasm.text()
        assert "Reassemble" in win.act_t_reasm.text()
        assert win.ai_dock.v1_group.title() == "Verification #1: Bit-Exact ASM"
        assert "#FFFFFF" in win.asm_editor.styleSheet()

        # SettingsDialog загружает и сохраняет новые поля
        sd = SettingsDialog(win)
        sd.avrdude_path.setText("/custom/avrdude")
        sd.simavr_path.setText("/custom/simavr")
        idx_baud = sd.baud_combo.findData(230400)
        assert idx_baud >= 0
        sd.baud_combo.setCurrentIndex(idx_baud)
        sd.save_and_close()
        assert config.get("custom_avrdude_path") == "/custom/avrdude"
        assert config.get("custom_simavr_path") == "/custom/simavr"
        assert config.get("default_baudrate") == 230400

        # DumpMcuDialog корректно собирает параметры и блокирует Start без avrdude
        with patch.object(HardwareManager, "list_serial_ports", return_value=[
            {"port": "COM7", "description": "Arduino Uno", "is_arduino": True}
        ]):
            dd = DumpMcuDialog(win, avrdude_found=False)
            assert dd.btn_start.isEnabled() is False
            params = dd.get_params()
            assert params["port"] == "COM7"
            assert params["mcu_type"] == "atmega328p"
            assert params["check_security"] is True
            dd.close()

        # Асинхронный compile_cpp: запускается в PipelineWorker и обновляет статус
        win.pm.create_project("async_test", "atmega328p")
        win.current_project_dir = win.pm.current_project_dir
        win.cpp_editor.setPlainText("int main(void) { return 0; }")
        with patch.object(win.compiler, "compile_cpp", return_value={"success": True, "error": ""}), \
             patch("gui.main_window.QMessageBox.information") as mock_info:
            win.action_compile_cpp()
            assert win.worker is not None
            assert win.worker.wait(5000)
            app.processEvents()
            assert mock_info.call_count == 1
        assert (win.current_project_dir / "reconstructed_src" / "reconstructed.cpp").is_file()

        # _on_worker_finished для dump_mcu сохраняет дамп, показывает отчёт и удаляет временный файл
        ih = IntelHex()
        ih.puts(0x0000, bytes([0x00, 0x00, 0x08, 0x95]))
        tmp_dump = tmp_path / "raw_dump.hex"
        ih.write_hex_file(str(tmp_dump))
        with patch("gui.main_window.QMessageBox.information") as mock_dump_info, \
             patch("gui.main_window.QMessageBox.question", return_value=QMessageBox.StandardButton.No):
            win._on_worker_finished({
                "type": "dump_mcu",
                "result": {
                    "dump": {"success": True, "file_path": tmp_dump},
                    "security": {
                        "success": True,
                        "security_info": {"raw_value": "0x00", "description": "Mode 3"},
                        "fuses": {"lfuse": "0xFF"},
                        "warnings": ["Optiboot warning"],
                    },
                    "temp_output": str(tmp_dump),
                    "mcu_type": "atmega328p",
                },
            })
            assert mock_dump_info.call_count == 1
        assert not tmp_dump.exists()
        assert win.pm.get_original_firmware_path() is not None

        # action_reasm_verify сохраняет отредактированный ASM и запускает verify_asm_file
        win.asm_editor.setPlainText(".section .text\n    nop\n")
        fake_vres = {
            "success": True,
            "is_verified": True,
            "verification": {"is_exact_match": True, "match_percent_bits": 100.0, "sha256_original": "abcd" * 16},
        }
        with patch.object(win.backend, "verify_asm_file", return_value=fake_vres) as mock_verify:
            win.action_reasm_verify()
            assert win.worker is not None
            assert win.worker.wait(5000)
            app.processEvents()
            assert mock_verify.call_count == 1
        assert "nop" in (win.current_project_dir / "disasm" / "firmware.asm").read_text(encoding="utf-8")

        win.close()
        app.processEvents()
    finally:
        config.config_path = orig_path
        config.settings = orig_data
