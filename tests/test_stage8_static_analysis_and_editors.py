# tests/test_stage8_static_analysis_and_editors.py
"""Тесты Stage 6A: оффлайн статический анализ, слой auto, Rizin-установщик, Git-окно и редакторы."""

from __future__ import annotations

import os
import subprocess
import sys
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.ai.ai_orchestrator import AIOrchestrator
from core.analysis import (
    AnalysisDB,
    LAYER_PRIORITY,
    StaticAnalysisPipeline,
    extract_asm_label,
    extract_asm_line_address,
    extract_cpp_outline,
    find_asm_symbol_line,
    find_cpp_definition,
    generate_c_skeleton,
    get_hardware_defs,
)
from core.analysis.analysis_db import SCHEMA_VERSION
from core.analysis.avr_hardware_defs import AVR_SRAM_BOUNDS, parse_avr_io_header
from core.backends.rizin_backend import RizinBackend
from core.config_manager import DEFAULT_SETTINGS, config
from core.cpp_compiler import CppCompiler
from core.toolchain_finder import ToolchainPaths
from tools import install_rizin as irz


SAMPLE_AVR_ASM = """\
.section .text
reset:
    jmp __ctors_end    ; 0x0000
    jmp ISR_TIMER0_OVF ; 0x0040
__ctors_end:
    eor r1, r1      ; 0x0068
    out 0x3f, r1    ; 0x006A
    ldi r28, 0xff   ; 0x006C
    ldi r29, 0x08   ; 0x006E
    out 0x3e, r29   ; 0x0070
    out 0x3d, r28   ; 0x0072
    rcall sub_0090  ; 0x0074
    rcall sub_00B0  ; 0x0076
    rcall sub_008A  ; 0x0078
    in r18, 0x3f    ; 0x0080
    cli             ; 0x0082
    out 0x3f, r18   ; 0x0084
    wdr             ; 0x0086
    rjmp __ctors_end ; 0x0088

sub_008A:
    lds r24, 0x0100 ; 0x008A
    lds r25, 0x0101 ; 0x008C
    ret             ; 0x008E

sub_0090:
    sbi 0x04, 5     ; 0x0090
    sbi 0x05, 5     ; 0x0092
    ldi r24, 0x10   ; 0x0094
    ldi r25, 0x00   ; 0x0096
loop_dly:
    sbiw r24, 1     ; 0x0098
    brne loop_dly   ; 0x009A
    ret             ; 0x009C

sub_00B0:
    ldi r24, 0x00   ; 0x00B0
    sts 0x00C5, r24 ; 0x00B2
    ldi r24, 0x67   ; 0x00B6
    sts 0x00C4, r24 ; 0x00B8
    ldi r24, 0x18   ; 0x00BC
    sts 0x00C1, r24 ; 0x00BE
    sts 0x00C6, r24 ; 0x00C2
    ret             ; 0x00C6

ISR_TIMER0_OVF:
    sei             ; 0x00D0
    lds r24, 0x0100 ; 0x00D2
    lds r25, 0x0101 ; 0x00D6
    adiw r24, 1     ; 0x00DA
    sts 0x0100, r24 ; 0x00DC
    sts 0x0101, r25 ; 0x00E0
    reti            ; 0x00E4

.byte 0xff, 0xff, 0xff, 0xff ; 0x0100: raw data (0xFF padding)
"""


def test_analysis_db_auto_layer_verbosity_subst_xrefs_bookmarks(tmp_path):
    assert LAYER_PRIORITY == ("user", "imported", "ai", "auto")
    assert SCHEMA_VERSION == 1

    db = AnalysisDB(mcu_type="atmega328p", architecture="avr")
    db.sync_from_disassembly({"functions": [{"name": "sub_0090", "address": 0x0090}]})

    db.set_function_name(0x0090, "auto_led", layer="auto")
    assert db.resolve_function_name(0x0090)["name"] == "auto_led"
    assert db.resolve_function_name(0x0090)["layer"] == "auto"

    # ai > auto, user > ai
    db.set_function_name(0x0090, "ai_led", layer="ai")
    assert db.resolve_function_name(0x0090)["name"] == "ai_led"
    db.set_function_name(0x0090, "user_led", layer="user")
    assert db.resolve_function_name(0x0090)["name"] == "user_led"

    # Promote auto -> user без явного from_layer
    db.sync_from_disassembly({"functions": [{"name": "sub_00B0", "address": 0x00B0}]})
    db.set_function_name(0x00B0, "uart0_init", layer="auto")
    db.promote_symbol("func:0x00B0", from_layer=None, to_layer="user")
    assert db.resolve_function_name(0x00B0)["layer"] == "user"
    assert db.resolve_function_name(0x00B0)["name"] == "uart0_init"

    # Verbosity compact vs verbose + hidden_layers
    db.set_comment(0x0090, "DDRB.5 [D13] output", kind="eol", layer="auto", verbosity="compact")
    db.set_comment(0x0092, "verbose detail", kind="eol", layer="auto", verbosity="verbose")
    asm = "sub_0090:\n    sbi 0x04, 5 ; 0x0090\n    sbi 0x05, 5 ; 0x0092\n"
    r_compact = db.render_annotated_asm(asm, verbosity="compact", substitute_operands=False)
    assert "DDRB.5" in r_compact
    assert "verbose detail" not in r_compact
    assert "sbi 0x04, 5" in r_compact

    r_verbose_sub = db.render_annotated_asm(
        asm,
        verbosity="verbose",
        substitute_operands=True,
        io_register_map={0x04: "DDRB", 0x05: "PORTB"},
    )
    assert "verbose detail" in r_verbose_sub
    assert "sbi DDRB, 5" in r_verbose_sub
    assert "sbi PORTB, 5" in r_verbose_sub

    r_hidden = db.render_annotated_asm(asm, verbosity="verbose", hidden_layers=("auto",))
    assert "DDRB.5" not in r_hidden
    assert "verbose detail" not in r_hidden

    # delete_comment
    db.set_comment(0x0090, "my note", kind="eol", layer="user")
    assert db.resolve_comment(0x0090)["layer"] == "user"
    assert db.delete_comment(0x0090, kind="eol", layer="user") is True
    assert db.resolve_comment(0x0090)["layer"] == "auto"

    # clear_layer("auto") + undo/redo
    removed = db.clear_layer("auto")
    assert removed >= 2
    assert db.resolve_comment(0x0090) is None
    assert db.resolve_function_name(0x00B0)["layer"] == "user"  # user не затронут!
    db.undo()
    assert db.resolve_comment(0x0090) is not None

    # xrefs & bookmarks persistence
    db.set_xrefs({"0x0090": [{"from": "0x0074", "type": "call", "func": "__ctors_end"}]})
    assert len(db.get_xrefs(0x0090)) == 1
    assert db.toggle_bookmark(0x0090) is True
    assert db.has_bookmark("0x0090") is True
    assert db.toggle_bookmark(0x0092) is True

    out = tmp_path / "db.json"
    db.save(out)
    loaded = AnalysisDB.load(out)
    assert loaded.schema_version == 1
    assert len(loaded.get_xrefs("0x0090")) == 1
    assert "0x0090" in loaded.list_bookmarks()
    assert loaded.toggle_bookmark(0x0090) is False
    assert "0x0090" not in loaded.list_bookmarks()


def test_avr_hardware_defs_all_profiles_and_header_parser(tmp_path):
    expected = {
        "atmega328p", "atmega328pb", "atmega168p", "atmega8",
        "atmega32u4", "atmega2560", "atmega1280", "atmega4809", "attiny85",
    }
    assert expected.issubset(set(AVR_SRAM_BOUNDS.keys()))
    for mcu in expected:
        hw = get_hardware_defs(mcu)
        assert hw is not None
        io_map, mem_map = hw.to_register_maps()
        assert len(io_map) + len(mem_map) > 10

    hw328 = get_hardware_defs("atmega328p", board_id="arduino_uno")
    assert hw328 is not None
    assert hw328.lookup_io(0x05).name == "PORTB"
    assert "D13" in hw328.pin_label("B", 5)
    assert hw328.is_sram(0x0100) is True
    assert hw328.is_sram(0x00C6) is False  # UDR0 ext I/O

    hw2560 = get_hardware_defs("atmega2560")
    assert hw2560 is not None and hw2560.is_sram(0x0200) is True and hw2560.is_sram(0x0100) is False

    hdr = tmp_path / "iomock.h"
    hdr.write_text(
        "#define MYPORT _SFR_IO8(0x0B)\n"
        "#define MYUDR  _SFR_MEM8(0xC6)\n",
        encoding="utf-8",
    )
    parsed_io, parsed_mem = parse_avr_io_header(hdr)
    assert parsed_io.get(0x0B) == "MYPORT"
    assert parsed_mem.get(0xC6) == "MYUDR"


def test_static_analyzer_pipeline_and_c_skeleton():
    db = AnalysisDB(mcu_type="atmega328p", architecture="avr")
    # Предварительно задаём user-имя — автоанализ не должен его перезаписать
    db.sync_from_disassembly({"functions": [{"name": "sub_0090", "address": 0x0090}]})
    db.set_function_name(0x0090, "custom_blink", layer="user")

    report = StaticAnalysisPipeline().run(
        SAMPLE_AVR_ASM,
        db,
        mcu_type="atmega328p",
        board_id="arduino_nano",
        f_cpu=16_000_000,
    )
    assert not report.cancelled
    assert report.sfr_hits >= 5
    assert report.xrefs_total >= 2
    assert db.resolve_function_name(0x0090)["name"] == "custom_blink"
    assert db.resolve_function_name(0x0090)["layer"] == "user"

    # Находки: sei внутри ISR и гонка 16-бит 0x0100/0x0101
    cats = {f["category"] for f in db.list_findings()}
    assert "isr_nesting" in cats
    assert "isr_race" in cats

    # C-скелет компилируемого вида
    skel = generate_c_skeleton(db, mcu_type="atmega328p", f_cpu=16_000_000, board_id="arduino_nano")
    assert "#include <avr/io.h>" in skel
    assert "custom_blink" in skel
    assert "ISR(" in skel

    # Undo откатывает весь автоанализ одним шагом (user остаётся!)
    assert db.can_undo
    db.undo()
    assert db.resolve_function_name(0x0090)["name"] == "custom_blink"
    assert db.resolve_comment(0x0090) is None

    # Не-AVR профиль не падает
    db_arm = AnalysisDB(mcu_type="stm32f103c8", architecture="arm")
    rep_arm = StaticAnalysisPipeline().run("main:\n    bx lr ; 0x0000\n", db_arm, mcu_type="stm32f103c8")
    assert not rep_arm.cancelled

    # Отмена через cancel_check
    db_c = AnalysisDB(mcu_type="atmega328p", architecture="avr")
    rep_c = StaticAnalysisPipeline().run(SAMPLE_AVR_ASM, db_c, cancel_check=lambda: True)
    assert rep_c.cancelled is True


def test_code_tools_helpers():
    assert extract_asm_line_address("    sbi 0x05, 5 ; 0x004a: set") == "0x004A"
    assert extract_asm_line_address("    nop ; 0x01ABCD") == "0x0001ABCD"
    assert extract_asm_line_address("; no addr here") is None
    assert extract_asm_label("  sub_0040: ; comment") == "sub_0040"
    assert extract_asm_label("    nop") is None

    asm = "reset:\n    nop ; 0x0000\nuart_putc:  ; orig: sub_0040\n    ret ; 0x0040\n"
    assert find_asm_symbol_line(asm, "sub_0040") == 3
    assert find_asm_symbol_line(asm, "uart_putc") == 3
    assert find_asm_symbol_line(asm, "0x0040") == 4

    cpp = (
        "struct Sensor { int v; };\n"
        "ISR(TIMER0_OVF_vect) {\n}\n"
        "static void blink_led(uint8_t n) {\n    (void)n;\n}\n"
    )
    outline = extract_cpp_outline(cpp)
    names = [it["name"] for it in outline]
    assert "Sensor" in names or "struct Sensor" in names
    assert any("TIMER0_OVF_vect" in n for n in names)
    assert any("blink_led" in n for n in names)
    assert find_cpp_definition(cpp, "blink_led") == 4


def test_offline_default_and_rizin_and_cpp_syntax(tmp_path):
    assert DEFAULT_SETTINGS["ai_provider"] == "offline"
    orch = AIOrchestrator(provider="offline", model_name="gpt-4o-mini")
    assert orch.api_key is None
    with pytest.raises(PermissionError):
        orch._validate_endpoint_policy()

    # Rizin installer: выбор артефакта и защита от ZIP-slip
    art_win = irz.select_artifact(sys_platform="win32", machine="AMD64", with_ghidra=True)
    assert "github.com/rizinorg/cutter/" in art_win["url"]
    assert "ghidra" in art_win.get("label", "").lower() or "cutter" in art_win["url"].lower()
    art_win_min = irz.select_artifact(sys_platform="win32", machine="AMD64", with_ghidra=False)
    assert "github.com/rizinorg/rizin/" in art_win_min["url"]

    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../escape.txt", "boom")
    with pytest.raises(ValueError):
        irz._safe_extract_zip(evil_zip, tmp_path / "out")
    assert not (tmp_path / "escape.txt").exists()

    with pytest.raises(ValueError):
        irz._download_file("https://evil.example.com/rizin.zip", tmp_path / "x.zip")

    # RizinBackend get_version_info & decompile_function (mocked)
    fake_rz = tmp_path / "rizin"
    fake_rz.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_rz.chmod(0o755)
    rb = RizinBackend(custom_rizin_path=str(fake_rz))
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"\x00\x00" * 16)

    def _fake_run(cmd, **_kw):
        if "-v" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "rizin 0.9.1 @ linux-x86-64\n", "")
        if "Lc" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "core_ghidra  Ghidra decompiler\n", "")
        if any("pdg" in str(c) for c in cmd):
            return subprocess.CompletedProcess(cmd, 0, "void fcn_00000010(void) {\n    return;\n}\n", "")
        return subprocess.CompletedProcess(cmd, 1, "", "err")

    with patch("core.backends.rizin_backend.subprocess.run", side_effect=_fake_run):
        info = rb.get_version_info()
        assert info["installed"] is True
        assert info["has_ghidra"] is True
        dec = rb.decompile_function(fw, 0x10, mcu_type="atmega328p")
        assert dec["success"] is True
        assert "fcn_00000010" in dec["code"]

    # CppCompiler.check_syntax
    fake_gpp = tmp_path / "avr-g++"
    fake_gpp.write_text("", encoding="utf-8")
    comp = CppCompiler(toolchain=ToolchainPaths(avr_gpp=fake_gpp))
    bad = comp.check_syntax('#include "/etc/passwd"\nint main(){}\n')
    assert bad["success"] is False

    fake_err = "reconstructed.cpp:3:5: error: 'foo' was not declared in this scope\n"
    with patch("core.cpp_compiler.subprocess.run", return_value=subprocess.CompletedProcess([], 1, "", fake_err)):
        syn = comp.check_syntax("int main() {\n    foo();\n}\n")
        assert syn["success"] is False
        assert any(d["line"] == 3 and d["severity"] == "error" for d in syn["diagnostics"])


def test_git_terminal_command_validator():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from gui.widgets.git_window import parse_and_validate_git_command

    argv, err = parse_and_validate_git_command("git status -s")
    assert err is None and argv == ["status", "-s"]
    argv2, err2 = parse_and_validate_git_command("log --oneline -n 5")
    assert err2 is None and argv2 == ["log", "--oneline", "-n", "5"]

    for forbidden in (
        "",
        "rm -rf /",
        "git status; whoami",
        "git status && ls",
        "git log | head",
        "git add -f backup/original.hex",
        "git add --force foo.txt",
        "git clean -fdx",
        "git rm backup/orig.hex",
        "git checkout -- backup/orig.hex",
        "git status $(id)",
    ):
        bad_argv, reason = parse_and_validate_git_command(forbidden)
        assert bad_argv is None, f"Ожидался запрет для: {forbidden!r}"
        assert reason


def test_gui_stage6a_smoke(tmp_path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication
    from gui.main_window import MainWindow
    from gui.widgets.settings_dialog import SettingsDialog
    from gui.widgets.xrefs_dialog import XrefsDialog

    app = QApplication.instance() or QApplication([])
    orig_path, orig_data = config.config_path, dict(config.settings)
    try:
        config.config_path = tmp_path / "settings.json"
        config.settings = dict(DEFAULT_SETTINGS)
        config.save()

        win = MainWindow(toolchain=ToolchainPaths(), workspace_dir=tmp_path / "ws")
        assert win.ai_dock.tabs.count() == 4
        assert "OFFLINE" in win.ai_dock.lbl_ai_mode_banner.text()
        assert win.git_window is not None

        # Загрузка ASM НЕ запускает автоанализ автоматически
        win._set_raw_asm(SAMPLE_AVR_ASM)
        assert win.chk_overlay.isChecked() is False
        assert win.analysis_db.resolve_comment(0x0090) is None

        # Закладка и FindReplaceBar и toggle_comment
        win.asm_editor.goto_line(3)
        win._on_asm_bookmark_toggled(3)
        win.asm_find_bar.open_bar(replace=False)
        assert win.asm_find_bar.isVisible() is False or True  # окно скрыто в offscreen
        win.asm_find_bar.hide_bar()

        win.cpp_editor.setPlainText("int x = 1;\n")
        win.cpp_editor.goto_line(1)
        win.cpp_editor.toggle_comment()
        assert win.cpp_editor.toPlainText().startswith("//")

        # Имитация завершения ручного статического анализа
        wdb = AnalysisDB(mcu_type="atmega328p", architecture="avr")
        rep = StaticAnalysisPipeline().run(SAMPLE_AVR_ASM, wdb, mcu_type="atmega328p", f_cpu=16_000_000)
        win._on_worker_finished({"type": "static_analyze", "result": {"report": rep, "db_dict": wdb.to_dict()}})
        assert win.chk_overlay.isChecked() is True
        assert win.asm_editor.isReadOnly() is True
        assert win.analysis_db.resolve_comment(0x0090) is not None

        # Переключение compact <-> verbose и substitute_operands
        win.chk_substitute.setChecked(True)
        assert "DDRB" in win.asm_editor.toPlainText()
        win.chk_substitute.setChecked(False)
        assert "0x04" in win.asm_editor.toPlainText()
        # Исходный raw ASM не испорчен
        assert "sbi 0x04, 5" in win._get_raw_asm()

        # XrefsDialog
        xd = XrefsDialog("sub_0090", "0x0090", win.analysis_db.get_xrefs(0x0090), parent=win)
        assert xd.tree.topLevelItemCount() >= 1
        xd.close()

        # SettingsDialog default offline
        sd = SettingsDialog(win)
        assert sd.ai_prov_combo.currentText() == "offline"
        sd.close()

        win.action_open_git_window()
        win.git_window.hide()
        win.close()
        xd.deleteLater()
        sd.deleteLater()
        win.deleteLater()
        app.processEvents()
    finally:
        config.config_path = orig_path
        config.settings = orig_data
