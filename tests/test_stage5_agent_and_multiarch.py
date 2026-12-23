"""Unit- и offscreen-GUI тесты для этапа 3: AnalysisDB, FirmwareAgent и мульти-МК бэкенды."""

from __future__ import annotations

import ast
import json
import os
import struct
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.ai.ai_orchestrator import AIOrchestrator
from core.ai.firmware_agent import FirmwareAgent
from core.ai.tools import AgentContext, build_default_registry
from core.analysis.analysis_db import AnalysisDB, is_valid_identifier, normalize_address
from core.analysis.chunker import chunk_asm_by_functions, chunk_text
from core.backends.capstone_backend import CapstoneBackend
from core.backends.ghidra_backend import GhidraHeadlessBackend
from core.backends.objdump_backend import GenericObjdumpBackend
from core.backends.registry import build_default_backend_registry
from core.backends.rizin_backend import RizinBackend
from core.hardware_manager import HardwareManager
from core.mcu_profiles import MCU_PROFILES, get_mcu_architectures, get_mcu_profile, list_mcu_profiles
from core.project_manager import ProjectManager
from core.toolchain_finder import ToolchainPaths

SAMPLE_ASM = """\
; header
.section .text,"ax",@progbits

reset_handler:
    cli  ; 0x0000: f8 94
    rcall sub_0010  ; 0x0002: 06 d0
    rjmp reset_handler  ; 0x0004: fd cf

sub_0010:
    ldi r24, 0x20  ; 0x0010: 80 e2
    out 0x05, r24  ; 0x0012: 85 b9
    ret  ; 0x0014: 08 95
"""


def _make_sample_disasm() -> dict:
    return {
        "asm_text": SAMPLE_ASM,
        "segments": [{"name": ".text", "start": 0x0000, "end": 0x0016}],
        "entry_points": [{"name": "reset_handler", "address": 0x0000, "address_hex": "0x0000"}],
        "functions": [
            {
                "name": "sub_0010",
                "address": 0x0010,
                "address_hex": "0x0010",
                "callers": ["0x0002"],
                "callees": [],
            }
        ],
    }


def _fake_llm_response(content: str = "", tool_calls=None):
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=content, tool_calls=tool_calls))]
    )


def _fake_tool_call(tc_id: str, name: str, arguments: dict | str):
    arg_str = arguments if isinstance(arguments, str) else json.dumps(arguments, ensure_ascii=False)
    return SimpleNamespace(id=tc_id, function=SimpleNamespace(name=name, arguments=arg_str))


# ---------------------------------------------------------------------------
# 1. AnalysisDB: слои, транзакции, undo/redo, рендер, персистентность
# ---------------------------------------------------------------------------

def test_analysis_db_layer_priority_and_promote():
    db = AnalysisDB()
    db.sync_from_disassembly(_make_sample_disasm())

    assert db.resolve_function_name(0x0010)["name"] == "sub_0010"

    r_ai = db.set_function_name("0x0010", "set_portb", layer="ai")
    assert r_ai["effective_value"] == "set_portb"
    assert r_ai["shadowed_by"] is None

    r_imp = db.set_function_name("0x0010", "HAL_LED_Init", layer="imported")
    assert r_imp["effective_value"] == "HAL_LED_Init"
    assert db.resolve_function_name(0x0010)["shadowed_ai"] == "set_portb"

    r_usr = db.set_function_name("0x0010", "led_on", layer="user")
    assert r_usr["effective_value"] == "led_on"

    # Новая запись AI НЕ перезаписывает user, а честно сообщает shadowed_by="user"
    r_ai2 = db.set_function_name("0x0010", "toggle_pb5", layer="ai")
    assert r_ai2["effective_value"] == "led_on"
    assert r_ai2["shadowed_by"] == "user"

    # Подтверждение AI-предложения в user
    db.promote_symbol("func:0x0010", from_layer="ai", to_layer="user")
    assert db.resolve_function_name(0x0010)["name"] == "toggle_pb5"
    assert db.resolve_function_name(0x0010)["layer"] == "user"


def test_analysis_db_transactions_undo_redo_and_rollback(tmp_path: Path):
    db = AnalysisDB()
    db.sync_from_disassembly(_make_sample_disasm())

    with db.transaction("AI batch", layer="ai"):
        db.set_function_name(0x0010, "led_enable", layer="ai")
        db.set_comment(0x0012, "Запись в PORTB", kind="eol", layer="ai")
        db.add_finding("0x0012", "LOW", "magic_number", "Прямая запись 0x20")

    assert db.can_undo is True
    assert len(db.history_summary()) == 1
    assert db.resolve_function_name(0x0010)["name"] == "led_enable"
    assert db.resolve_comment(0x0012, "eol")["text"] == "Запись в PORTB"
    assert len(db.findings) == 1

    # Откат при исключении внутри транзакции
    with pytest.raises(RuntimeError):
        with db.transaction("Broken tx", layer="ai"):
            db.set_function_name(0x0010, "should_rollback", layer="ai")
            raise RuntimeError("boom")
    assert db.resolve_function_name(0x0010)["name"] == "led_enable"

    # Атомарное сохранение и загрузка с сохранением undo-стека
    db_file = tmp_path / "analysis_db.json"
    db.save(db_file)
    loaded = AnalysisDB.load(db_file)
    assert loaded.can_undo is True

    # Один undo откатывает весь пакет
    loaded.undo()
    assert loaded.resolve_function_name(0x0010)["name"] == "sub_0010"
    assert loaded.resolve_comment(0x0012, "eol") is None
    assert len(loaded.findings) == 0
    assert loaded.can_redo is True

    loaded.redo()
    assert loaded.resolve_function_name(0x0010)["name"] == "led_enable"
    assert len(loaded.findings) == 1

    # Повторный sync_from_disassembly не затирает пользовательские/AI слои
    loaded.sync_from_disassembly(_make_sample_disasm())
    assert loaded.resolve_function_name(0x0010)["name"] == "led_enable"

    # Импорт результатов AIOrchestrator в слой 'ai' одной транзакцией
    stats = loaded.import_orchestrator_annotations([
        {
            "original_name": "sub_0010",
            "address": "0x0010",
            "analysis": {
                "suggested_name": "orch_led_on",
                "summary": "Enables LED on PB5",
                "variables": [{"register_or_address": "r24", "inferred_name": "pin_mask", "type": "uint8_t"}],
                "vulnerabilities_and_bugs": [{"line_or_address": "0x0012", "severity": "LOW", "description": "Hardcoded mask"}],
            },
        }
    ])
    assert stats["renamed"] == 1 and stats["variables"] == 1 and stats["summaries"] == 1 and stats["findings"] == 1
    assert loaded.resolve_function_name(0x0010)["name"] == "orch_led_on"
    loaded.undo()
    assert loaded.resolve_function_name(0x0010)["name"] == "led_enable"


def test_analysis_db_validation_and_rendering():
    assert is_valid_identifier("init_uart0")
    assert not is_valid_identifier("return")
    assert not is_valid_identifier("r24")
    assert not is_valid_identifier("1bad")
    assert normalize_address("0x10") == (16, "0x0010")
    assert normalize_address(0x08000040) == (0x08000040, "0x08000040")

    db = AnalysisDB()
    db.sync_from_disassembly(_make_sample_disasm())
    with pytest.raises(ValueError):
        db.set_function_name(0x0010, "int", layer="ai")
    with pytest.raises(ValueError):
        db.define_type("Bad", '#include "/etc/passwd"\nstruct Bad { int x; };', layer="ai")

    # Дедупликация findings
    f1 = db.add_finding("0x0010", "HIGH", "race", "No cli/sei")
    f2 = db.add_finding("0x0010", "HIGH", "race", "No cli/sei")
    assert f1["changed"] is True
    assert f2["changed"] is False

    db.set_function_name(0x0010, "led_on", layer="user")
    db.set_function_summary(0x0010, "Включает светодиод", prototype="void led_on(void)", tags=["gpio"], layer="ai")
    db.set_comment(0x0012, "PORTB = 0x20", kind="eol", layer="ai")

    rendered = db.render_annotated_asm(SAMPLE_ASM)
    assert "; [USER RENAME] sub_0010 -> led_on" in rendered
    assert "; [PROTO] void led_on(void)" in rendered
    assert "out 0x05, r24  ; 0x0012: 85 b9  ; [AI] PORTB = 0x20" in rendered

    renamed_asm, mapping = db.export_renamed_asm(SAMPLE_ASM)
    assert mapping == {"sub_0010": "led_on"}
    assert "rcall led_on" in renamed_asm
    assert "led_on:" in renamed_asm

    # Коллизия с существующей меткой reset_handler пропускается
    db.set_function_name(0x0010, "reset_handler", layer="user")
    _, mapping2 = db.export_renamed_asm(SAMPLE_ASM)
    assert mapping2 == {}


def test_chunker_text_and_functions():
    lines = [f"    nop  ; line {i}" for i in range(120)]
    chunks = chunk_text("\n".join(lines), max_chars=400, overlap_lines=3)
    assert len(chunks) > 1
    assert all(len(c.text) <= 400 for c in chunks)
    assert chunks[0].start_line == 1
    assert chunks[-1].end_line == 120

    # Большая одиночная строка усекается без бесконечного цикла
    huge = chunk_text("A" * 5000, max_chars=512, overlap_lines=2)
    assert len(huge) == 1
    assert "[truncated]" in huge[0].text

    fn_chunks = chunk_asm_by_functions(SAMPLE_ASM, _make_sample_disasm()["functions"], max_chars=1000)
    assert len(fn_chunks) == 1
    assert "sub_0010" in fn_chunks[0].function_name


# ---------------------------------------------------------------------------
# 2. Внутренний AI-агент: изоляция, Pydantic-защита, native/json/auto, cancel
# ---------------------------------------------------------------------------

def test_internal_agent_module_isolation():
    forbidden = {"gui", "subprocess", "shutil", "socket", "ctypes"}
    for rel in ("core/ai/tools.py", "core/ai/firmware_agent.py", "core/analysis/analysis_db.py"):
        tree = ast.parse((ROOT_DIR / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden, f"{rel} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in forbidden, f"{rel} imports {node.module}"


def test_agent_registry_security_and_truncation():
    db = AnalysisDB()
    db.sync_from_disassembly(_make_sample_disasm())
    reg = build_default_registry()

    # Попытка передать лишний аргумент layer="user" отклоняется extra="forbid"
    ctx = AgentContext(db=db, raw_asm=SAMPLE_ASM)
    rec, payload = reg.execute(ctx, "rename_function", {"address": "0x0010", "new_name": "pwn", "layer": "user"})
    assert rec.ok is False
    assert json.loads(payload)["ok"] is False
    assert db.resolve_function_name(0x0010)["name"] == "sub_0010"

    # Режим read_only блокирует все write-инструменты
    ro_ctx = AgentContext(db=db, raw_asm=SAMPLE_ASM, read_only=True)
    assert all(not t.is_write for t in reg.list_tools(read_only=True))
    rec_ro, _ = reg.execute(ro_ctx, "set_comment", {"address": "0x0010", "text": "hi"})
    assert rec_ro.ok is False

    # Сверхдлинный ответ инструмента усекается в валидный JSON
    big_ctx = AgentContext(db=db, raw_asm="\n".join(f"    nop  ; match_token {i}" for i in range(1000)))
    _, big_payload = reg.execute(big_ctx, "search_asm", {"query": "match_token", "max_results": 100})
    parsed = json.loads(big_payload)
    assert parsed["ok"] is True


def test_firmware_agent_native_tools_and_single_undo():
    db = AnalysisDB()
    db.sync_from_disassembly(_make_sample_disasm())
    db.set_comment(0x0010, "Ручной комментарий", kind="eol", layer="user")

    responses = [
        _fake_llm_response(tool_calls=[
            _fake_tool_call("c1", "list_functions", {}),
            _fake_tool_call("c2", "get_function_asm", {"identifier": "sub_0010"}),
        ]),
        _fake_llm_response(tool_calls=[
            _fake_tool_call("c3", "rename_function", {"address": "0x0010", "new_name": "drive_pb5_high"}),
            _fake_tool_call("c4", "set_comment", {"address": "0x0010", "text": "AI comment", "kind": "eol"}),
            _fake_tool_call("c5", "set_comment", {"address": "0x0012", "text": "Write PORTB", "kind": "eol"}),
        ]),
        _fake_llm_response(content="Функция sub_0010 переименована в drive_pb5_high."),
    ]
    call_iter = iter(responses)

    orch = AIOrchestrator(api_key="sk-test", model_name="gpt-4o-mini", provider="openai")
    agent = FirmwareAgent(orch, mode="native_tools", completion_fn=lambda **_kw: next(call_iter))
    res = agent.run("Проаннотируй sub_0010", db=db, raw_asm=SAMPLE_ASM)

    assert res.success is True
    assert res.steps_used == 3
    assert res.changes_count == 3
    assert res.shadowed_count == 1  # 0x0010 eol перекрыт user
    assert res.transaction_id is not None
    assert db.resolve_function_name(0x0010)["name"] == "drive_pb5_high"
    assert db.resolve_comment(0x0010, "eol")["text"] == "Ручной комментарий"
    assert db.resolve_comment(0x0012, "eol")["text"] == "Write PORTB"

    # Один undo откатывает все правки агента, не трогая ручной комментарий!
    db.undo()
    assert db.resolve_function_name(0x0010)["name"] == "sub_0010"
    assert db.resolve_comment(0x0012, "eol") is None
    assert db.resolve_comment(0x0010, "eol")["text"] == "Ручной комментарий"


def test_firmware_agent_json_loop_and_auto_fallback_and_cancel():
    db = AnalysisDB()
    db.sync_from_disassembly(_make_sample_disasm())

    # 1) auto fallback: шаг 1 падает с неподдержкой tools -> json_loop
    calls = {"n": 0}
    def fake_comp(**kw):
        calls["n"] += 1
        if "tools" in kw:
            raise RuntimeError("This model does not support tools")
        if calls["n"] == 2:
            return _fake_llm_response(json.dumps({
                "thought": "rename it",
                "tool_calls": [{"name": "rename_function", "arguments": {"address": "0x0010", "new_name": "pb5_set"}}],
            }))
        return _fake_llm_response(json.dumps({"final_answer": "Готово!"}))

    orch_local = AIOrchestrator(provider="ollama", model_name="qwen2.5-coder", local_only=True)
    agent = FirmwareAgent(orch_local, mode="auto", completion_fn=fake_comp)
    res = agent.run("Переименуй sub_0010", db=db, raw_asm=SAMPLE_ASM)
    assert res.success is True
    assert res.mode_used == "json_loop"
    assert db.resolve_function_name(0x0010)["name"] == "pb5_set"

    # 2) Отмена во время работы откатывает транзакцию
    flag = {"stop": False}
    def fake_cancel_comp(**_kw):
        flag["stop"] = True
        return _fake_llm_response(tool_calls=[
            _fake_tool_call("c1", "rename_function", {"address": "0x0010", "new_name": "never_saved"})
        ])

    agent2 = FirmwareAgent(orch_local, mode="native_tools", completion_fn=fake_cancel_comp)
    res_cancel = agent2.run("test", db=db, raw_asm=SAMPLE_ASM, cancel_check=lambda: flag["stop"])
    assert res_cancel.cancelled is True
    assert db.resolve_function_name(0x0010)["name"] == "pb5_set"

    # 3) local_only блокирует облачный провайдер
    orch_cloud = AIOrchestrator(api_key="sk-x", provider="openai", model_name="gpt-4o-mini", local_only=True)
    agent3 = FirmwareAgent(orch_cloud, completion_fn=fake_cancel_comp)
    res_blocked = agent3.run("test", db=db, raw_asm=SAMPLE_ASM)
    assert res_blocked.success is False
    assert "local_only" in res_blocked.error


# ---------------------------------------------------------------------------
# 3. Многоархитектурные профили и бэкенды
# ---------------------------------------------------------------------------

def test_mcu_profiles_and_hardware_guard(tmp_path: Path):
    for key in ("atmega328p", "atmega2560", "attiny85", "stm32f103c8", "stm32f407vg", "esp32c3", "tc1796_ecu", "mpc5554_ecu"):
        assert key in MCU_PROFILES
    assert get_mcu_profile("mpc5554_ecu")["endianness"] == "big"
    assert get_mcu_profile("stm32f103c8")["default_base_addr"] == 0x0800_0000
    # ATmega328P/PB use AVR8's standard 16-bit program-space language, not the
    # extended-PC atmega256 language variant intended for larger AVRs.
    assert get_mcu_profile("atmega328p")["ghidra_lang"] == "avr8:LE:16:default"
    assert get_mcu_profile("atmega328pb")["ghidra_lang"] == "avr8:LE:16:default"
    assert get_mcu_profile("atmega2560")["ghidra_lang"] == "avr8:LE:16:atmega256"
    # Все AVR указывают на языки, которые есть в Ghidra (Atmel/data/languages/avr8.ldefs)
    known = {"avr8:LE:16:default", "avr8:LE:16:extended", "avr8:LE:16:atmega256", "avr8:LE:24:xmega"}
    assert {p["ghidra_lang"] for p in MCU_PROFILES.values() if p["architecture"] == "avr"} <= known
    assert set(get_mcu_architectures()) >= {"avr", "arm", "riscv", "tricore", "ppc"}
    assert len(list_mcu_profiles("ecu")) == 0  # фильтр по architecture, не category
    assert len(list_mcu_profiles("arm")) >= 2

    hw = HardwareManager(avrdude_path="avrdude")
    r_sec = hw.read_mcu_security_and_fuses("COM1", mcu_type="stm32f103c8")
    r_dump = hw.dump_flash("COM1", tmp_path / "out.hex", mcu_type="tc1796_ecu")
    assert r_sec["success"] is False and "AVR" in r_sec["error"]
    assert r_dump["success"] is False and "AVR" in r_dump["error"]


def test_objdump_backend_cortex_m_vectors(tmp_path: Path):
    # Минимальный Cortex-M бинарник: SP=0x20005000, Reset=0x08000041 (Thumb bit=1), NMI=0x08000045
    raw = bytearray(0x48)
    struct.pack_into("<III", raw, 0, 0x2000_5000, 0x0800_0041, 0x0800_0045)
    fw = tmp_path / "stm32.bin"
    fw.write_bytes(raw)

    fake_od = tmp_path / "arm-none-eabi-objdump"
    fake_od.write_text("#!/bin/sh\n")
    fake_od.chmod(0o755)

    od_stdout = (
        " 8000040:\tf000 f801 \tbl\t0x8000046\n"
        " 8000044:\tbf00      \tnop\n"
        " 8000046:\t4770      \tbx\tlr\n"
    )
    backend = GenericObjdumpBackend(search_dirs=[tmp_path])
    ok, missing = backend.check_tools("stm32f103c8")
    assert ok is True and missing == []

    with patch("core.backends.objdump_backend.subprocess.run",
               return_value=subprocess.CompletedProcess([], 0, stdout=od_stdout, stderr="")):
        rt = backend.round_trip_verify(fw, tmp_path / "out.asm", tmp_path / "reasm.bin", mcu_type="stm32f103c8")

    assert rt["success"] is True
    assert rt["read_only"] is True
    assert rt["is_verified"] is False
    dis = rt["disassembly"]
    assert "0x08000040" in dis["labels"] and dis["labels"]["0x08000040"] == "Reset_Handler"
    assert any(f["name"] == "sub_08000046" for f in dis["functions"])
    assert "Cortex-M Initial SP: 0x20005000" in dis["asm_text"]


def test_rizin_and_ghidra_and_capstone_backends(tmp_path: Path):
    fw = tmp_path / "ecu.bin"
    fw.write_bytes(b"\x00\x00\x00\x00" * 4)

    # Rizin (PowerPC big-endian ЭБУ)
    fake_rz = tmp_path / "rizin"
    fake_rz.write_text("#!/bin/sh\n")
    fake_rz.chmod(0o755)
    rz_out = (
        json.dumps([{"name": "fcn.00000000", "offset": 0, "size": 16}])
        + "\n__MCU_IDE_SPLIT__\n"
        + json.dumps([{"offset": 0, "bytes": "60000000", "disasm": "nop", "type": "nop"}])
    )
    rz = RizinBackend(custom_rizin_path=fake_rz)
    captured = []
    captured_env = []
    def fake_rz_run(cmd, **kw):
        captured.append(cmd)
        captured_env.append(kw.get("env") or {})
        return subprocess.CompletedProcess(cmd, 0, stdout=rz_out, stderr="")
    with patch("core.backends.rizin_backend.subprocess.run", side_effect=fake_rz_run):
        res = rz.disassemble(fw, mcu_type="mpc5554_ecu")
    argv = captured[0]
    assert "-N" in argv and "-n" in argv and "cfg.sandbox=true" in argv
    e_idx = argv.index("-E")
    assert argv[e_idx + 1] == "big"
    assert not any("cfg.bigendian" in tok for tok in argv)
    c_str = argv[argv.index("-c") + 1]
    assert "echo __MCU_IDE_SPLIT__" in c_str and "?e " not in c_str and "aa; aac" in c_str
    assert captured_env[0].get("RZ_LOGCOLORS") == "0"
    assert res["architecture"] == "ppc"
    assert res["stats"]["instructions"] == 1

    # Ghidra Headless (TriCore ЭБУ)
    gh_support = tmp_path / "ghidra" / "support"
    gh_support.mkdir(parents=True)
    fake_ah = gh_support / "analyzeHeadless"
    fake_ah.write_text("#!/bin/sh\n")
    fake_ah.chmod(0o755)
    gh = GhidraHeadlessBackend(custom_ghidra_dir=tmp_path / "ghidra")
    assert gh.check_tools("tc1796_ecu")[0] is True

    def fake_gh_run(cmd, **_kw):
        out_json = Path(cmd[cmd.index("-postScript") + 2])
        out_json.write_text(json.dumps({
            "functions": [{"name": "FUN_80000000", "address": 0x80000000, "callers": [], "callees": []}],
            "instructions": [[0x80000000, "00 00", "nop", ""]],
        }), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
    with patch("core.backends.ghidra_backend.subprocess.run", side_effect=fake_gh_run):
        gres = gh.disassemble(fw, mcu_type="tc1796_ecu")
    assert gres["functions"][0]["name"] == "FUN_80000000"

    # Capstone при отсутствии пакета честно сообщает False
    with patch("core.backends.capstone_backend.HAS_CAPSTONE", False):
        cb = CapstoneBackend()
        assert cb.check_tools("stm32f103c8")[0] is False

    # BackendRegistry выбирает доступный бэкенд по профилю
    reg = build_default_backend_registry()
    b, ok, _ = reg.select_for_mcu(
        "tc1796_ecu",
        toolchain=ToolchainPaths(),
        extra_paths={"custom_rizin_path": fake_rz},
    )
    assert b.backend_id == "rizin" and ok is True
    probe = reg.probe_all("stm32f103c8", toolchain=ToolchainPaths(), extra_paths={"custom_rizin_path": fake_rz})
    assert any(p["id"] == "rizin" and p["available"] for p in probe)
    assert any(p["id"] == "avr" and not p["compatible"] for p in probe)


# ---------------------------------------------------------------------------
# 4. Offscreen GUI: вкладки AIDock, внутренний агент, undo/redo, overlay, MCU
# ---------------------------------------------------------------------------

def test_gui_stage3_agent_undo_overlay_and_multi_mcu(tmp_path: Path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication
    from core.config_manager import config
    from gui.main_window import MainWindow
    from gui.widgets.dump_mcu_dialog import DumpMcuDialog
    from gui.widgets.settings_dialog import SettingsDialog

    app = QApplication.instance() or QApplication([])
    orig_path = config.config_path
    orig_data = dict(config.settings)
    try:
        config.config_path = tmp_path / "settings.json"
        config.update({"language": "ru", "theme": "dark", "default_mcu": "atmega328p"})

        win = MainWindow(toolchain=ToolchainPaths(), workspace_dir=tmp_path / "ws")
        assert win.ai_dock.tabs.count() == 4
        assert win.git_window is not None
        assert win.git_widget is win.git_window.git_widget
        assert win.mcu_selector.count() == len(MCU_PROFILES)

        # Переключение MCU на STM32 обновляет backend и статусбар
        idx_stm = win.mcu_selector.findData("stm32f103c8")
        assert idx_stm >= 0
        win.mcu_selector.setCurrentIndex(idx_stm)
        assert win.current_mcu == "stm32f103c8"
        assert "stm32f103c8" in win.lbl_backend_status.text()

        # Возвращаемся к atmega328p, создаём проект и загружаем ASM
        win.mcu_selector.setCurrentIndex(win.mcu_selector.findData("atmega328p"))
        proj_dir = win.pm.create_project("s3_proj", "atmega328p")
        win.current_project_dir = proj_dir
        win.analysis_db.sync_from_disassembly(_make_sample_disasm())
        win.pm.save_disasm(SAMPLE_ASM)
        win._set_raw_asm(SAMPLE_ASM)
        win._refresh_analysis_views()

        # Запуск внутреннего агента с моком LLM (включая HTML-строку в ответе для проверки plain text)
        seq = iter([
            _fake_llm_response(tool_calls=[
                _fake_tool_call("c1", "rename_function", {"address": "0x0010", "new_name": "blink_led"})
            ]),
            _fake_llm_response(content="<b>Готово</b>: sub_0010 -> blink_led"),
        ])
        mock_agent = FirmwareAgent(
            AIOrchestrator(api_key="sk-test", provider="openai", model_name="gpt-4o-mini"),
            mode="native_tools",
            completion_fn=lambda **_kw: next(seq),
        )
        with patch.object(win, "_build_firmware_agent", return_value=mock_agent):
            win.action_run_agent("Переименуй sub_0010", read_only=False)
            assert win.worker is not None
            assert win.worker.wait(5000)
            app.processEvents()

        assert win.analysis_db.resolve_function_name(0x0010)["name"] == "blink_led"
        assert win.ai_dock.symbols_tree.topLevelItemCount() == 1
        assert win.ai_dock.btn_undo.isEnabled() is True
        assert "<b>Готово</b>" in win.ai_dock.agent_log.toPlainText()
        assert (proj_dir / "disasm" / "analysis_db.json").is_file()

        # Переключатель overlay показывает аннотацию и возвращает raw ASM при выключении
        win.chk_overlay.setChecked(True)
        assert "[AI RENAME] sub_0010 -> blink_led" in win.asm_editor.toPlainText()
        assert win.asm_editor.isReadOnly() is True
        win.chk_overlay.setChecked(False)
        assert "[AI RENAME]" not in win.asm_editor.toPlainText()
        assert win.asm_editor.isReadOnly() is False

        # Подтверждение в слой user
        win.action_promote_symbol("func:0x0010")
        assert win.analysis_db.resolve_function_name(0x0010)["layer"] == "user"

        # Undo / Redo через MainWindow
        win.action_undo_analysis()
        assert win.analysis_db.resolve_function_name(0x0010)["layer"] == "ai"
        win.action_undo_analysis()
        assert win.analysis_db.resolve_function_name(0x0010)["name"] == "sub_0010"
        win.action_redo_analysis()
        assert win.analysis_db.resolve_function_name(0x0010)["name"] == "blink_led"

        # SettingsDialog сохраняет новые поля этапа 3
        sd = SettingsDialog(win)
        sd.agent_steps_spin.setValue(20)
        sd.agent_mode_combo.setCurrentIndex(sd.agent_mode_combo.findData("json_loop"))
        sd.rizin_path.setText("/opt/rizin/bin/rizin")
        sd.ghidra_dir.setText("/opt/ghidra")
        sd.arm_toolchain_dir.setText("/opt/arm/bin")
        sd.backend_combo.setCurrentIndex(sd.backend_combo.findData("rizin"))
        sd.save_and_close()
        assert config.get("agent_max_steps") == 20
        assert config.get("agent_mode") == "json_loop"
        assert config.get("custom_rizin_path") == "/opt/rizin/bin/rizin"
        assert config.get("preferred_backend") == "rizin"

        # DumpMcuDialog содержит только AVR-профили
        with patch.object(HardwareManager, "list_serial_ports", return_value=[]):
            dd = DumpMcuDialog(win, avrdude_found=False)
            ids = [dd.mcu_combo.itemData(i) for i in range(dd.mcu_combo.count())]
            assert all(MCU_PROFILES[i]["architecture"] == "avr" for i in ids)
            assert "stm32f103c8" not in ids
            dd.close()

        # ProjectManager корректно загружает сохранённую AnalysisDB
        pm2 = ProjectManager(tmp_path / "ws")
        pm2.open_project(proj_dir)
        reloaded = pm2.load_analysis_db()
        assert reloaded.resolve_function_name(0x0010)["name"] == "blink_led"

        win.close()
        app.processEvents()
    finally:
        config.config_path = orig_path
        config.settings = orig_data
