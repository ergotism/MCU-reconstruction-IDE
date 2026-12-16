# tests/test_stage6_agent_v2_inspector_git.py
"""Тесты Этапа 4: BinaryInspector, list_strings/read_bytes, память агента, Review&Diff,
чанкинг и мультиархитектурные промпты AIOrchestrator, Strings/Hex+Entropy GUI и Git проекта."""

from __future__ import annotations

import json
import os
import random
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from core.ai.ai_orchestrator import AIOrchestrator
from core.ai.firmware_agent import FirmwareAgent, ProposedChange, apply_proposed_changes
from core.ai.prompts import get_arch_cpp_guidelines
from core.ai.tools import AgentContext, build_default_registry
from core.analysis.analysis_db import AnalysisDB
from core.analysis.binary_inspector import BinaryInspector, shannon_entropy
from core.config_manager import config
from core.git_tracker import ProjectGitTracker
from core.toolchain_finder import ToolchainPaths


def _native_resp(content: str = "", tool_calls=None):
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
    msg = SimpleNamespace(content=content, tool_calls=tcs or None)
    return SimpleNamespace(choices=[SimpleNamespace(message=msg)])


def _sample_firmware_bytes() -> bytes:
    buf = bytearray(b"\xff" * 0x100)
    # ASCII строка по адресу 0x0010
    s_ascii = b"BOOTLOADER_V2.3\x00"
    buf[0x10 : 0x10 + len(s_ascii)] = s_ascii
    # UTF-16LE строка по адресу 0x0040
    s_u16 = "USB_MIDI".encode("utf-16le") + b"\x00\x00"
    buf[0x40 : 0x40 + len(s_u16)] = s_u16
    # Калибровочная таблица u16le по адресу 0x0080
    table = struct.pack("<4H", 1000, 2000, 3500, 5000)
    buf[0x80 : 0x80 + len(table)] = table
    # Псевдослучайный блок (высокая энтропия) 0x0100..0x02FF
    rng = random.Random(42)
    buf.extend(rng.randbytes(512))
    return bytes(buf)


def test_binary_inspector_strings_bytes_and_entropy(tmp_path: Path):
    data = _sample_firmware_bytes()
    fw = tmp_path / "fw.bin"
    fw.write_bytes(data)

    insp = BinaryInspector.from_file(fw, mcu_type="stm32f103c8")
    assert insp.total_bytes == len(data)
    base = 0x08000000

    strings = insp.extract_strings(min_len=4)
    texts = {(s.text, s.encoding, s.address) for s in strings}
    assert ("BOOTLOADER_V2.3", "ascii", base + 0x10) in texts
    assert ("USB_MIDI", "utf-16le", base + 0x40) in texts

    rb = insp.read_bytes(base + 0x80, length=8)
    assert rb["length"] == 8
    assert insp.decode_integers(rb["data"], "u16le") == [1000, 2000, 3500, 5000]

    dump = insp.format_hex_dump(base + 0x10, length=16)
    assert "08000010" in dump

    assert shannon_entropy(b"\xff" * 256) == 0.0
    ent = insp.compute_entropy(block_size=128)
    assert ent["blocks"][0].entropy < 3.0
    assert ent["segments"][0]["max_entropy"] > 6.5

    # UTF-16BE для big-endian (PowerPC)
    be_seg = (".rodata", 0x1000, b"\x00\x00" + "BOSCH_ECU".encode("utf-16be") + b"\x00\x00")
    be_insp = BinaryInspector([be_seg], endianness="big")
    be_strs = be_insp.extract_strings(min_len=4)
    assert any(s.text == "BOSCH_ECU" and s.encoding == "utf-16be" for s in be_strs)


def test_agent_tools_list_strings_and_read_bytes():
    seg = (".flash", 0x0000, _sample_firmware_bytes())
    insp = BinaryInspector([seg], address_bits=16)
    db = AnalysisDB()
    ctx = AgentContext(db=db, inspector=insp, read_only=True)
    reg = build_default_registry()

    schema_names = {s["function"]["name"] for s in reg.to_openai_schemas(read_only=True)}
    assert "list_strings" in schema_names
    assert "read_bytes" in schema_names

    rec_s, _ = reg.execute(ctx, "list_strings", {"query": "BOOT", "encoding": "ascii"}, step=1)
    assert rec_s.ok is True
    assert rec_s.data["total"] == 1
    assert rec_s.data["strings"][0]["text"] == "BOOTLOADER_V2.3"

    rec_b, _ = reg.execute(ctx, "read_bytes", {"address": "0x0080", "length": 8, "encoding": "u16le"}, step=2)
    assert rec_b.ok is True
    assert rec_b.data["values"] == [1000, 2000, 3500, 5000]

    # Без загруженного образа — чистая ошибка, не исключение
    rec_no, _ = reg.execute(AgentContext(db=db, inspector=None), "list_strings", {}, step=3)
    assert rec_no.ok is False


def test_agent_session_history_and_selective_review_apply():
    db = AnalysisDB(mcu_type="atmega328p", architecture="avr")
    db.sync_from_disassembly({
        "functions": [
            {"name": "sub_0010", "address": 0x0010, "address_hex": "0x0010"},
            {"name": "sub_0020", "address": 0x0020, "address_hex": "0x0020"},
        ]
    })
    db.set_function_name(0x0020, "manual_uart", layer="user")

    seen_messages = []

    def fake_llm(**kwargs):
        seen_messages.append(list(kwargs["messages"]))
        if len(seen_messages) == 1:
            return _native_resp(tool_calls=[
                {"name": "rename_function", "arguments": {"address": "0x0010", "new_name": "init_timer0", "rationale": "TCCR0B write", "confidence": 0.9}},
                {"name": "rename_function", "arguments": {"address": "0x0020", "new_name": "ai_uart", "rationale": "UDR0 write", "confidence": 0.7}},
            ])
        if len(seen_messages) == 2:
            return _native_resp(content="Переименовал init_timer0 и предложил ai_uart.")
        return _native_resp(content="Продолжаю с учётом предыдущего хода.")

    orch = AIOrchestrator(api_key="sk-test", provider="openai", model_name="gpt-4o-mini")
    agent = FirmwareAgent(orch, mode="native_tools", completion_fn=fake_llm)

    # Запуск на изолированной копии (как в MainWindow при ревью)
    work_db = AnalysisDB.from_dict(db.to_dict())
    res1 = agent.run("Назови функции", db=work_db)
    assert res1.success is True
    assert len(res1.proposed_changes) == 2
    assert res1.proposed_changes[0].before == "sub_0010"
    assert res1.proposed_changes[0].after == "init_timer0"
    assert res1.proposed_changes[1].shadowed_by == "user"
    assert len(res1.updated_history) == 2

    # Вторая реплика получает историю первой
    res2 = agent.run("А что насчёт прерываний?", db=work_db, conversation_history=res1.updated_history, read_only=True)
    assert res2.success is True
    assert any(m["role"] == "user" and m["content"] == "Назови функции" for m in seen_messages[2])
    assert any(m["role"] == "assistant" and "init_timer0" in m["content"] for m in seen_messages[2])
    assert len(res2.updated_history) == 4

    # Применяем к оригинальной db ТОЛЬКО первую правку с повышением в слой user
    info = apply_proposed_changes(db, [res1.proposed_changes[0]], target_layer="user")
    assert info["applied"] == 1
    assert db.resolve_function_name(0x0010)["name"] == "init_timer0"
    assert db.resolve_function_name(0x0010)["layer"] == "user"
    assert db.resolve_function_name(0x0020)["name"] == "manual_uart"
    assert db.resolve_function_name(0x0020)["shadowed_ai"] is None
    assert db.can_undo is True
    db.undo()
    assert db.resolve_function_name(0x0010)["name"] == "sub_0010"


def test_orchestrator_multiarch_guidelines_and_chunking():
    assert "<avr/io.h>" in get_arch_cpp_guidelines("avr", "ATmega328P")
    arm_g = get_arch_cpp_guidelines("arm", "STM32F103C8")
    assert "Do NOT include <avr/io.h>" in arm_g and "Cortex-M" in arm_g
    assert "BIG-ENDIAN" in get_arch_cpp_guidelines("ppc", "MPC5554")
    assert "TriCore" in get_arch_cpp_guidelines("tricore", "TC1796")

    orch = AIOrchestrator(api_key="sk-test", provider="openai", model_name="gpt-4o-mini")
    calls = []

    def fake_call(sys_p: str, usr_p: str):
        idx = len(calls) + 1
        calls.append((sys_p, usr_p))
        return {
            "c_code": f"#include <stdint.h>\n#include <stdbool.h>\nvoid fn_{idx}(void) {{}}\n",
            "global_variables": [{"name": "g_shared", "type": "volatile uint32_t", "address_or_reg": "0x20000000"}],
            "hardware_peripherals_used": ["GPIOA", f"TIM{idx}"],
            "reconstruction_notes": f"note {idx}",
        }

    # Большой набор функций -> разбиение на несколько чанков
    funcs = [
        {
            "original_name": f"sub_{i:04X}",
            "address": f"0x{i:04X}",
            "analysis": {
                "suggested_name": f"worker_{i}",
                "summary": f"work {i}",
                "annotated_asm": "nop\n" * 400,
            },
        }
        for i in range(4)
    ]
    with patch.object(orch, "_call_llm_json", side_effect=fake_call):
        merged = orch.reconstruct_cpp_project(funcs, mcu_type="stm32f103c8", max_prompt_chars=2500)

    assert len(calls) >= 2
    assert "Cortex-M" in calls[0][0]
    assert merged["chunked"] is True
    assert merged["chunks_count"] == len(calls)
    assert merged["c_code"].count("#include <stdint.h>") == 1
    assert merged["c_code"].count("#include <stdbool.h>") == 1
    assert len(merged["global_variables"]) == 1
    assert "GPIOA" in merged["hardware_peripherals_used"]


@pytest.mark.skipif(shutil.which("git") is None, reason="git binary not installed")
def test_project_git_tracker_lifecycle_and_backup_guard(tmp_path: Path):
    proj = tmp_path / "ecu_proj"
    (proj / "backup").mkdir(parents=True)
    (proj / "disasm").mkdir()
    (proj / "reconstructed_src").mkdir()
    orig_fw = proj / "backup" / "original.bin"
    orig_fw.write_bytes(b"\xde\xad\xbe\xef")
    asm = proj / "disasm" / "firmware.asm"
    asm.write_text("; v1\nnop\n", encoding="utf-8")

    tracker = ProjectGitTracker(proj)
    assert tracker.is_initialized() is False
    # Без .git не должно читать родительский репозиторий и падать
    assert tracker.status()["initialized"] is False
    assert tracker.log() == []

    init_res = tracker.init_repo()
    assert init_res["success"] is True
    assert tracker.is_initialized() is True
    assert (proj / ".gitignore").is_file()

    # backup/ не должен попадать в коммит
    commits = tracker.log()
    assert len(commits) == 1
    files_v1 = tracker.list_commit_files(commits[0].hash)
    assert "disasm/firmware.asm" in files_v1
    assert not any(f.startswith("backup/") for f in files_v1)

    # Второй коммит + diff + восстановление
    asm.write_text("; v2\nret\n", encoding="utf-8")
    c2 = tracker.commit("Change nop to ret")
    assert c2["success"] is True and c2["committed"] is True
    diff_txt = tracker.show_commit_diff(tracker.log()[0].hash)
    assert "-nop" in diff_txt and "+ret" in diff_txt

    # Попытка восстановить backup/ или path traversal блокируется
    with pytest.raises(PermissionError):
        tracker.restore_file(commits[0].hash, "backup/original.bin")
    with pytest.raises(ValueError):
        tracker.restore_file(commits[0].hash, "../outside.txt")
    with pytest.raises(ValueError):
        tracker.restore_file(";rm -rf /", "disasm/firmware.asm")

    # Легитимное восстановление disasm/firmware.asm
    rest = tracker.restore_file(commits[0].hash, "disasm/firmware.asm")
    assert rest.is_file()
    assert "nop" in asm.read_text(encoding="utf-8")


def test_gui_stage4_widgets_and_mainwindow_integration(tmp_path: Path):
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication
    from gui.main_window import MainWindow
    from gui.widgets.agent_review_dialog import AgentReviewDialog
    from gui.widgets.hex_entropy_widget import HexEntropyWidget
    from gui.widgets.strings_widget import StringsWidget

    app = QApplication.instance() or QApplication([])

    # AgentReviewDialog выбор правок
    ch1 = ProposedChange(0, "rename_function", "0x0010", "func:0x0010", "sub_0010", "init_gpio", "DDRB", 0.9, None, {})
    ch2 = ProposedChange(1, "rename_function", "0x0020", "func:0x0020", "my_fn", "ai_fn", "guess", 0.5, "user", {})
    dlg = AgentReviewDialog([ch1, ch2])
    # ch2 перекрыт user -> снят по умолчанию
    assert [c.after for c in dlg.selected_changes()] == ["init_gpio"]
    dlg.chk_promote.setChecked(True)
    assert dlg.promote_to_user() is True
    dlg.close()

    # StringsWidget и HexEntropyWidget
    seg = (".flash", 0x0000, _sample_firmware_bytes())
    insp = BinaryInspector([seg], address_bits=16)
    sw = StringsWidget()
    sw.set_inspector(insp)
    assert sw.tree.topLevelItemCount() >= 2
    sw.search_input.setText("BOOTLOADER")
    assert sw.tree.topLevelItemCount() == 1

    hw = HexEntropyWidget()
    hw.set_inspector(insp)
    assert hw.goto_address(0x0040) is True
    assert "0040" in hw.hex_view.toPlainText()
    sw.close()
    hw.close()

    # MainWindow интеграция
    orig_path, orig_data = config.config_path, dict(config.settings)
    try:
        config.config_path = tmp_path / "settings.json"
        config.settings = dict(orig_data)
        config.save()

        win = MainWindow(toolchain=ToolchainPaths(), workspace_dir=tmp_path / "ws")
        assert win.left_tabs.count() == 3
        assert win.ai_dock.tabs.count() == 3
        assert win.git_window is not None

        proj_dir = win.pm.create_project("Stage4Test", "atmega328p")
        win.current_project_dir = proj_dir
        fw = tmp_path / "sample.bin"
        fw.write_bytes(_sample_firmware_bytes())
        win.pm.save_original_firmware(fw)
        win._reload_binary_inspector()
        win._bind_git_tracker()

        assert win.binary_inspector is not None
        assert win.strings_widget.tree.topLevelItemCount() >= 2
        win.strings_widget.string_selected.emit(0x0010)
        assert win.left_tabs.currentIndex() == 2

        win.asm_editor.setPlainText("; test asm\nnop\n")
        win.cpp_editor.setPlainText("int main(void) { return 0; }\n")
        win.action_save_asm()
        win.action_save_cpp()
        assert (proj_dir / "disasm" / "firmware.asm").is_file()
        assert (proj_dir / "reconstructed_src" / "reconstructed.cpp").is_file()

        # Проверка ревью-ветки _on_worker_finished
        win.analysis_db.sync_from_disassembly({"functions": [{"name": "sub_0010", "address": 0x0010}]})
        from core.ai.firmware_agent import AgentRunResult
        fake_res = AgentRunResult(
            success=True,
            final_answer="Done",
            steps_used=1,
            proposed_changes=[
                ProposedChange(
                    0, "rename_function", "0x0010", "func:0x0010", "sub_0010", "led_on", "PORTB", 0.95, None,
                    {"address": "0x0010", "new_name": "led_on", "rationale": "PORTB", "confidence": 0.95},
                )
            ],
            updated_history=[{"role": "user", "content": "hi"}, {"role": "assistant", "content": "Done"}],
            changes_count=1,
        )
        with patch.object(AgentReviewDialog, "exec", return_value=1):
            win._on_worker_finished({
                "type": "agent_run",
                "result": {"run": fake_res, "db_dict": win.analysis_db.to_dict(), "goal": "hi", "review": True},
            })
        assert win.analysis_db.resolve_function_name(0x0010)["name"] == "led_on"
        assert len(win.agent_history) == 2

        win.action_clear_agent_chat()
        assert win.agent_history == []

        # Проверка GitWidget в отдельном GitWindow + восстановление ASM в MainWindow
        if shutil.which("git") is not None:
            win.git_widget._on_init()
            assert win.git_tracker is not None and win.git_tracker.is_initialized()
            c_first = win.git_tracker.log()[0].hash
            win.asm_editor.setPlainText("; modified\nret\n")
            win.action_save_asm()
            assert len(win.git_tracker.log()) >= 2
            win.git_tracker.restore_file(c_first, "disasm/firmware.asm")
            win._on_git_file_restored("disasm/firmware.asm")
            assert "nop" in win.asm_editor.toPlainText()

        win.close()
        app.processEvents()
    finally:
        config.config_path = orig_path
        config.settings = orig_data
