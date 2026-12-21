# tests/test_stage11_stage6d_rizin_and_graphs.py
"""Тесты Stage 6D: полная интеграция Rizin/rz-ghidra, XrefsPanelWidget, Call Graph / CFG."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.analysis.analysis_db import AnalysisDB, FunctionRecord, normalize_address
from core.analysis.call_graph import (
    GraphNode,
    build_call_graph,
    build_cfg_from_asm,
    build_cfg_from_rizin,
    filter_call_graph_neighborhood,
)
from core.analysis.rizin_importer import (
    RizinImportReport,
    apply_rizin_analysis,
    build_decompiled_bundle,
)
from core.backends.rizin_backend import RizinBackend, _parse_tagged_rz_output

SAMPLE_ASM = """\
.section .text
reset_handler:
    call main        ; 0x0000
    jmp reset_handler ; 0x0004

main:
    ldi r24, 0x01    ; 0x0010
    call sub_0028    ; 0x0012
    and r24, r24     ; 0x0016
    breq L_zero      ; 0x0018
    call sub_0040    ; 0x001A
    rjmp L_done      ; 0x001E
L_zero:
    nop              ; 0x0020
L_done:
    rjmp main        ; 0x0022
    ret              ; 0x0024

sub_0028:
    in r24, 0x00     ; 0x0028
    ret              ; 0x002A

sub_0040:
    out 0x0b, r24    ; 0x0040
    ret              ; 0x0042
"""


def _make_fake_rizin(tmp_path: Path, *, with_ghidra: bool = True, bin_name: str = "rizin") -> Path:
    """Создаёт исполняемый Python-stub, имитирующий CLI `rizin` 0.9+ (или `r2`)."""
    script = tmp_path / bin_name
    log_file = tmp_path / "rizin_args.log"
    ghidra_line = "ghidra   Ghidra decompiler" if with_ghidra else ""
    body = f"""#!{sys.executable}
import json, os, sys
args = sys.argv[1:]
sl = os.environ.get("SLEIGHHOME", "")
with open({str(log_file)!r}, "a", encoding="utf-8") as f:
    f.write(f"SLEIGHHOME={{sl}} | " + " ".join(args) + "\\n")
if "-v" in args:
    print("rizin 0.9.1 @ linux-x86-64" if {bin_name!r} == "rizin" else "radare2 5.9.0")
    sys.exit(0)
cmd = ""
if "-c" in args:
    i = args.index("-c")
    if i + 1 < len(args):
        cmd = args[i + 1]
if cmd.strip() == "Lc":
    print("Plugins:\\n{ghidra_line}")
    sys.exit(0)

seek = 0
parts = [p.strip() for p in cmd.split(";") if p.strip()]
for p in parts:
    if p.startswith("s "):
        try:
            seek = int(p[2:].strip(), 0)
        except ValueError:
            pass
    elif p.startswith("echo "):
        print(p[5:].strip())
    elif p.startswith("?e "):
        if {bin_name!r} == "rizin":
            sys.stderr.write("ERROR: core: Error while parsing command\\n")
            sys.exit(0)
        print(p[3:].strip())
    elif p == "pdg":
        if seek < 0x20:
            sys.stderr.write("Ghidra Decompiler Error: No function in Scope\\n")
        else:
            print("int read_sensor(void) {{ return PORTB; }}")
    elif p.startswith("agf json"):
        print(json.dumps({{
            "nodes": [
                {{"id": 0, "title": "0x10", "offset": 0x10, "out_nodes": [2, 1], "body": "  ; CALL XREF\\nfcn.00000010();\\nldi r24, 1\\nbreq 0x20\\n"}},
                {{"id": 1, "title": "0x1a", "offset": 0x1a, "out_nodes": [3], "body": "call 0x40\\n"}},
                {{"id": 2, "title": "0x20", "offset": 0x20, "out_nodes": [3], "body": "nop\\n"}},
                {{"id": 3, "title": "0x22", "offset": 0x22, "out_nodes": [0], "body": "rjmp 0x10\\nret\\n"}},
            ],
        }}))
    elif p.startswith("agfj"):
        print(json.dumps([{{
            "name": "main",
            "offset": 0x10,
            "blocks": [
                {{"offset": 0x10, "size": 10, "jump": 0x20, "fail": 0x1a, "ops": [{{"offset": 0x10, "opcode": "ldi r24, 1"}}, {{"offset": 0x18, "opcode": "breq 0x20"}}]}},
                {{"offset": 0x1a, "size": 6, "jump": 0x22, "ops": [{{"offset": 0x1a, "opcode": "call 0x40"}}]}},
                {{"offset": 0x20, "size": 2, "jump": 0x22, "ops": [{{"offset": 0x20, "opcode": "nop"}}]}},
                {{"offset": 0x22, "size": 4, "jump": 0x10, "ops": [{{"offset": 0x22, "opcode": "rjmp 0x10"}}, {{"offset": 0x24, "opcode": "ret"}}]}},
            ],
        }}]))
    elif p == "aflj":
        print(json.dumps([
            {{"offset": 0x10, "name": "sym.main_app", "size": 22, "signature": "void main_app(void)", "callrefs": [{{"from": 0x12, "to": 0x28, "type": "CALL"}}]}},
            {{"offset": 0x28, "name": "sym.read_sensor", "size": 4, "signature": "uint8_t read_sensor(void)", "codexrefs": [{{"from": 0x12, "to": 0x28, "type": "CALL"}}]}},
            {{"offset": 0x40, "name": "fcn.00000040", "size": 4}},
        ]))
    elif p in ("axlj", "axj"):
        print(json.dumps([
            {{"from": 0x12, "to": 0x28, "type": "CALL", "opcode": "call 0x28"}},
            {{"from": 0x1a, "to": 0x40, "type": "CALL", "opcode": "call 0x40"}},
            {{"from": 0x28, "to": 0x0025, "type": "DATA"}},
            {{"from": 0x40, "to": 0x0100, "type": "STRN"}},
            {{"from": 0x42, "to": 0x0108, "type": "WRITE"}},
        ]))
    elif p.startswith(("afvlj @ ", "afvj @ ")):
        addr = int(p.split("@", 1)[1].strip(), 0)
        if addr == 0x10:
            print(json.dumps({{
                "reg": [{{"name": "mode", "type": "uint8_t", "kind": "reg", "ref": {{"base": "r24"}}}}],
                "sp": [{{"name": "buf_idx", "type": "int16_t", "kind": "sp", "ref": {{"base": "SP", "offset": 4}}}}],
            }}))
        else:
            print(json.dumps([{{"name": "raw_val", "type": "uint8_t", "kind": "reg"}}]))
    elif p.startswith("pdg @ "):
        addr = int(p.split("@", 1)[1].strip(), 0)
        if addr < 0x20:
            sys.stderr.write("Ghidra Decompiler Error: No function in Scope\\n")
        else:
            print("/* decompiled 0x%04X */\\nvoid fn_%04x(void) {{}}" % (addr, addr))
"""
    script.write_text(body, encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return script


def test_parse_tagged_rz_output():
    raw = (
        "noise\n"
        "__V__16\n"
        '[{"name": "x", "type": "uint8_t"}]\n'
        "__P__40\n"
        "int f(void) {\n  return 1;\n}\n"
    )
    all_vars: dict = {}
    decompiled: dict = {}
    _parse_tagged_rz_output(raw, "__V__", "__P__", all_vars, decompiled)
    assert all_vars == {16: [{"name": "x", "type": "uint8_t"}]}
    assert "return 1;" in decompiled[40]
    # Ошибка Ghidra Decompiler Error не должна попадать в decompiled
    err_dec: dict = {}
    _parse_tagged_rz_output("__P__8\nGhidra Decompiler Error: No sleigh specification\n", "__V__", "__P__", {}, err_dec)
    assert err_dec == {}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX executable stub")
def test_rizin_backend_analyze_decompile_cfg(tmp_path: Path):
    stub = _make_fake_rizin(tmp_path, with_ghidra=True)
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"\x00\x00" * 64)

    # Создаём рядом lib/rizin/plugins/rz_ghidra_sleigh — проверяем автопроброс SLEIGHHOME через env
    sleigh = tmp_path / "lib" / "rizin" / "plugins" / "rz_ghidra_sleigh"
    sleigh.mkdir(parents=True)

    rz = RizinBackend(custom_rizin_path=str(stub))
    assert rz.supports_decompile is False  # на классе остаётся False

    dec = rz.decompile_function(fw, 0x28, mcu_type="atmega328p")
    assert dec["success"] is True, dec
    assert dec["address_hex"] == "0x0028"
    assert "read_sensor" in dec["code"]

    # Ошибка rz-ghidra в stderr (при пустом stdout) + подсказка для таблицы векторов
    dec_vec = rz.decompile_function(fw, 0x08, mcu_type="atmega328p")
    assert dec_vec["success"] is False
    assert "No function in Scope" in dec_vec["error"]
    assert "векторов" in dec_vec["error"]

    # Rizin 0.9+ `agf json` возвращает {"nodes": [...]}
    cfg = rz.get_function_cfg(fw, 0x10, mcu_type="atmega328p")
    assert cfg["success"] is True, cfg
    assert len(cfg["cfg"]["nodes"]) == 4
    gd_09 = build_cfg_from_rizin(cfg["cfg"])
    assert len(gd_09.nodes) == 4
    assert any(e.kind == "true" and gd_09.nodes[e.dst].address_hex == "0x0020" for e in gd_09.edges)
    assert any(e.kind == "false" and gd_09.nodes[e.dst].address_hex == "0x001A" for e in gd_09.edges)
    assert any(e.is_back_edge for e in gd_09.edges)
    # Служебные заголовки `; CALL XREF` и `fcn.00000010();` очищены
    assert all(not ln.startswith(";") for ln in gd_09.nodes["bb_0"].body_lines)

    res = rz.analyze_firmware(fw, mcu_type="atmega328p", include_decompile=True)
    assert res["success"] is True, res
    assert res["has_ghidra"] is True
    assert len(res["functions"]) == 3
    assert len(res["xrefs"]) == 5  # дубль 0x12->0x28 из callrefs не добавлен
    assert 0x10 in res["vars"]
    assert 0x28 in res["vars"]
    assert 0x10 not in res["decompiled"]  # пропущена (No function in Scope)
    assert 0x28 in res["decompiled"]
    assert any("No function in Scope" in w for w in res["warnings"])

    log_txt = (tmp_path / "rizin_args.log").read_text(encoding="utf-8")
    assert "cfg.sandbox=true" in log_txt
    assert "cfg.bigendian" not in log_txt
    assert "ghidra.sleighhome=" not in log_txt
    assert f"SLEIGHHOME={sleigh.resolve()}" in log_txt
    assert " -n -m 0x0 " in log_txt
    assert "echo __MCU_RZ_XREFS__; axlj" in log_txt
    assert "afvlj @ 0x10" in log_txt
    assert "agf json @ 0x10" in log_txt
    assert "?e " not in log_txt
    assert "-c Lc --" in log_txt
    assert "scr.interactive=false" in log_txt
    assert "-N" in log_txt
    assert "-q" in log_txt

    # Проверка обратной совместимости с Radare2 (`r2`)
    r2_dir = tmp_path / "r2bin"
    r2_dir.mkdir()
    stub_r2 = _make_fake_rizin(r2_dir, with_ghidra=False, bin_name="r2")
    r2 = RizinBackend(custom_rizin_path=str(stub_r2))
    cfg_r2 = r2.get_function_cfg(fw, 0x10, mcu_type="mpc5554_ecu")
    assert cfg_r2["success"] is True and len(cfg_r2["cfg"]["blocks"]) == 4
    r2_log = (r2_dir / "rizin_args.log").read_text(encoding="utf-8")
    assert "agfj @ 0x10" in r2_log
    assert "cfg.bigendian=true" in r2_log

    # Проверка импорта Rizin 0.9 `callrefs`/`codexrefs` (from/to) -> call graph edge + from_func
    db09 = AnalysisDB()
    apply_rizin_analysis(db09, {
        "success": True,
        "functions": [
            {"offset": 0, "name": "fcn.00000000", "size": 8, "minbound": 0, "maxbound": 8,
             "callrefs": [{"from": 2, "to": 8, "type": "CALL"}]},
            {"offset": 8, "name": "fcn.00000008", "size": 10, "minbound": 8, "maxbound": 18,
             "codexrefs": [{"from": 2, "to": 8, "type": "CALL"}]},
        ],
        "xrefs": [{"from": 2, "to": 8, "type": "CALL"}],
    })
    assert "0x0008" in db09.functions["0x0000"].callees
    assert "0x0000" in db09.functions["0x0008"].callers
    assert db09.get_xrefs("0x0008")[0]["from_func"] == "fcn_00000000"
    cg09 = build_call_graph(db09)
    assert any(e.src == "0x0000" and e.dst == "0x0008" for e in cg09.edges)

    # Без rz-ghidra — предупреждение, но анализ функций/xrefs успешен
    ng_dir = tmp_path / "ng"
    ng_dir.mkdir()
    stub_ng = _make_fake_rizin(ng_dir, with_ghidra=False)
    rz_ng = RizinBackend(custom_rizin_path=str(stub_ng))
    res_ng = rz_ng.analyze_firmware(fw, mcu_type="atmega328p", include_decompile=True)
    assert res_ng["success"] is True
    assert res_ng["has_ghidra"] is False
    assert res_ng["decompiled"] == {}
    assert any("rz-ghidra" in w for w in res_ng["warnings"])


def test_apply_rizin_analysis_layers_and_undo():
    db = AnalysisDB()
    _, ah10 = normalize_address(0x10)
    _, ah28 = normalize_address(0x28)
    _, ah40 = normalize_address(0x40)
    db.functions[ah10] = FunctionRecord(address=0x10, address_hex=ah10, original_name="main")
    db.functions[ah28] = FunctionRecord(address=0x28, address_hex=ah28, original_name="sub_0028")
    db.functions[ah40] = FunctionRecord(address=0x40, address_hex=ah40, original_name="sub_0040")
    db.set_function_name(ah10, "my_user_main", layer="user")
    db.set_xrefs({ah28: [{"from_addr": "0x0002", "from_func": "reset_handler", "kind": "call"}]})

    analysis_res = {
        "success": True,
        "mcu_type": "atmega328p",
        "version": "rizin 0.8.1",
        "has_ghidra": True,
        "functions": [
            {"offset": 0x10, "name": "sym.rz_main", "size": 22, "signature": "void rz_main(void)"},
            {"offset": 0x28, "name": "sym.read_sensor", "size": 4, "signature": "uint8_t read_sensor(void)"},
            {"offset": 0x40, "name": "fcn.00000040", "size": 4},  # генерик — не переименовывать
            {"offset": 0x60, "name": "sym.new_helper", "size": 8},
        ],
        "vars": {
            0x10: {
                "reg": [{"name": "mode", "type": "uint8_t", "kind": "reg", "ref": {"base": "r24"}}],
                "sp": [{"name": "buf_idx", "type": "int16_t", "kind": "sp", "ref": {"base": "SP", "offset": 4}}],
            },
            0x28: [{"name": "raw_val", "type": "uint8_t", "kind": "reg"}],
        },
        "xrefs": [
            {"from": 0x12, "to": 0x28, "type": "CALL"},
            {"from": 0x02, "to": 0x28, "type": "CALL"},  # дубль
            {"from": 0x40, "to": 0x100, "type": "STRN"},
            {"from": 0x42, "to": 0x108, "type": "WRITE"},
        ],
        "decompiled": {
            0x28: "uint8_t read_sensor(void) { return 42; }",
        },
        "warnings": [],
    }

    rep = apply_rizin_analysis(db, analysis_res, layer="imported")
    assert isinstance(rep, RizinImportReport)
    assert rep.functions_registered == 1  # 0x60
    assert rep.functions_renamed == 3     # 0x10, 0x28, 0x60 (fcn.00000040 пропущена)
    assert rep.shadowed_by_user == 1      # 0x10 перекрыта слоем user
    assert rep.prototypes_added == 2
    assert rep.vars_added == 3
    assert rep.xrefs_added == 3           # 1 дубль отброшен
    assert rep.decompiled_count == 1
    assert "Rizin" in rep.format_summary()

    # user побеждает imported
    assert db.resolve_function_name(ah10)["name"] == "my_user_main"
    assert db.resolve_function_name(ah28)["name"] == "read_sensor"
    assert db.resolve_function_name(ah40)["name"] == "sub_0040"
    assert db.resolve_function_name("0x0060")["name"] == "new_helper"

    # Xrefs объединены и типы смаплены
    x28 = db.get_xrefs(ah28)
    assert len(x28) == 2
    assert db.get_xrefs("0x0100")[0]["kind"] == "string"
    assert db.get_xrefs("0x0108")[0]["kind"] == "write"

    bundle = build_decompiled_bundle(analysis_res, db=db)
    assert "read_sensor" in bundle
    assert "return 42" in bundle

    # Undo откатывает транзакцию
    assert db.can_undo is True
    db.undo()
    assert db.resolve_function_name(ah28)["name"] == "sub_0028"


def test_call_graph_cfg_and_layout():
    db = AnalysisDB()
    for addr, name, callees in [
        (0x00, "reset_handler", ["main"]),
        (0x10, "main", ["0x0028", "0x0040"]),
        (0x28, "sub_0028", []),
        (0x40, "sub_0040", ["0x0028"]),
        (0x80, "sub_0080", []),  # изолированная
    ]:
        _, ah = normalize_address(addr)
        db.functions[ah] = FunctionRecord(address=addr, address_hex=ah, original_name=name, callees=list(callees))

    cg = build_call_graph(db, SAMPLE_ASM, hide_isolated=True)
    assert "0x0080" not in cg.nodes
    assert len(cg.nodes) == 4
    assert len(cg.edges) >= 4
    assert cg.nodes["0x0000"].role == "entry"
    dot = cg.to_dot()
    assert dot.startswith("digraph")
    assert "->" in dot

    # Нет перекрытий по X в одном Y-ряду
    by_y: dict[float, list[GraphNode]] = {}
    for nd in cg.nodes.values():
        by_y.setdefault(nd.y, []).append(nd)
    for row in by_y.values():
        row.sort(key=lambda n: n.x)
        for a, b in zip(row, row[1:]):
            assert a.x + a.width <= b.x
    rows = sorted(by_y.items())
    for (_y_a, row_a), (y_b, _row_b) in zip(rows, rows[1:]):
        assert y_b >= max(n.y + n.height for n in row_a) + 88

    sub = filter_call_graph_neighborhood(cg, "0x0010", depth=1)
    assert set(sub.nodes.keys()) == {"0x0000", "0x0010", "0x0028", "0x0040"}

    # Fallback: пустые callees → сбор call/rcall из ASM
    db_asm = AnalysisDB()
    cg_asm = build_call_graph(db_asm, SAMPLE_ASM, hide_isolated=True)
    assert len(cg_asm.nodes) >= 3
    assert len(cg_asm.edges) >= 2

    cfg = build_cfg_from_asm(SAMPLE_ASM, "main", db=db)
    assert cfg.kind == "cfg"
    assert len(cfg.nodes) >= 3
    assert any(e.is_back_edge for e in cfg.edges)
    assert "digraph" in cfg.to_dot()

    # build_cfg_from_rizin
    agfj = {
        "name": "main",
        "offset": 0x10,
        "blocks": [
            {"offset": 0x10, "jump": 0x20, "fail": 0x18, "ops": [{"offset": 0x10, "opcode": "breq 0x20"}]},
            {"offset": 0x18, "jump": 0x20, "ops": [{"offset": 0x18, "opcode": "nop"}]},
            {"offset": 0x20, "jump": 0x10, "ops": [{"offset": 0x20, "opcode": "rjmp 0x10"}]},
        ],
    }
    rcfg = build_cfg_from_rizin(agfj)
    assert len(rcfg.nodes) == 3
    assert any(e.kind == "true" for e in rcfg.edges)
    assert any(e.kind == "false" for e in rcfg.edges)
    assert any(e.is_back_edge for e in rcfg.edges)


def test_gui_xrefs_graph_and_mainwindow(tmp_path: Path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication, QMessageBox

    from core.config_manager import DEFAULT_SETTINGS, config
    from core.toolchain_finder import ToolchainPaths
    from gui.main_window import MainWindow
    from gui.widgets.graph_widget import GraphWidget
    from gui.widgets.xrefs_panel import XrefsPanelWidget

    app = QApplication.instance() or QApplication([])

    # 1) XrefsPanelWidget
    xp = XrefsPanelWidget(theme_name="dark")
    xp.set_xrefs(
        {
            "0x0028": [
                {"from_addr": "0x0012", "from_func": "main", "kind": "call"},
                {"from_addr": "0x0040", "from_func": "helper", "kind": "jump"},
            ],
            "0x0100": [{"from_addr": "0x0044", "from_func": "helper", "kind": "string"}],
        },
        name_resolver=lambda a: "read_sensor" if a == "0x0028" else "",
    )
    assert xp.tree.topLevelItemCount() == 3
    xp.cmb_kind.setCurrentIndex(xp.cmb_kind.findData("call"))
    assert xp.tree.topLevelItemCount() == 1
    xp.clear_filter()
    xp.ed_search.setText("read_sensor")
    assert xp.tree.topLevelItemCount() == 2
    xp.clear_filter()
    xp.focus_on_target("0x0100")
    assert xp.tree.topLevelItemCount() == 1
    assert xp.lbl_focus.isVisibleTo(xp)
    got_addrs: list[str] = []
    xp.address_selected.connect(got_addrs.append)
    xp._on_double_click(xp.tree.topLevelItem(0), 0)
    assert got_addrs == ["0x0044"]
    xp.apply_theme("light")
    xp.deleteLater()

    # 2) GraphWidget
    db = AnalysisDB()
    for addr, name, callees in [(0x10, "main", ["0x0028"]), (0x28, "sub_0028", [])]:
        _, ah = normalize_address(addr)
        db.functions[ah] = FunctionRecord(address=addr, address_hex=ah, original_name=name, callees=callees)
    gw = GraphWidget(theme_name="dark")
    gw.set_data(db, SAMPLE_ASM)
    assert gw.scene.items()
    gw.show_function_cfg("0x0010")
    assert gw.cmb_mode.currentData() == "cfg"
    assert gw._current_graph.kind == "cfg"
    assert len(gw._current_graph.nodes) >= 3
    assert gw.btn_zoom_in is not None
    before_zoom = abs(gw.view.transform().m11())
    gw.btn_zoom_in.click()
    assert abs(gw.view.transform().m11()) > before_zoom
    for _ in range(80):
        gw.view.apply_zoom(1.2)
    assert abs(gw.view.transform().m11()) <= 30.0
    assert gw._edge_pen(gw._current_graph.edges[0], highlighted=False).widthF() >= 2.0
    dot_path = tmp_path / "g.dot"
    png_path = tmp_path / "g.png"
    with patch("PySide6.QtWidgets.QFileDialog.getSaveFileName", return_value=(str(dot_path), "")):
        gw.export_dot()
    with patch("PySide6.QtWidgets.QFileDialog.getSaveFileName", return_value=(str(png_path), "")):
        gw.export_png()
    assert dot_path.is_file() and "digraph" in dot_path.read_text(encoding="utf-8")
    assert png_path.is_file() and png_path.stat().st_size > 100
    gw.apply_theme("matrix")
    gw.deleteLater()

    # 3) MainWindow интеграция
    orig_path = config.config_path
    orig_settings = dict(config.settings)
    try:
        config.config_path = tmp_path / "settings.json"
        config.settings = dict(DEFAULT_SETTINGS)
        config.save()

        win = MainWindow(toolchain=ToolchainPaths(), workspace_dir=tmp_path / "ws")
        assert win.left_tabs.count() == 4
        assert win.ai_dock.tabs.count() == 4
        assert win.minimumSizeHint().width() <= 960
        assert win.dock_ai.minimumSizeHint().width() <= 340
        win.resize(1280, 720)
        app.processEvents()
        assert win.width() == 1280 and win.height() == 720
        assert hasattr(win, "act_m_rizin_import")
        assert win.graph_widget is not None
        assert win.ai_dock.xrefs_panel is not None

        win._set_raw_asm(SAMPLE_ASM)
        with patch.object(QMessageBox, "information"):
            win._on_worker_finished({
                "type": "rizin_import",
                "include_decompile": True,
                "result": {
                    "success": True,
                    "version": "rizin 0.8.1",
                    "has_ghidra": True,
                    "mcu_type": "atmega328p",
                    "functions": [
                        {"offset": 0x10, "name": "sym.main", "size": 22},
                        {"offset": 0x28, "name": "sym.read_sensor", "size": 4},
                    ],
                    "vars": {},
                    "xrefs": [{"from": 0x12, "to": 0x28, "type": "CALL"}],
                    "decompiled": {0x28: "uint8_t read_sensor(void) { return 1; }"},
                    "warnings": [],
                },
            })
        assert win.ai_dock.xrefs_panel.tree.topLevelItemCount() == 1
        assert "read_sensor" in win.cpp_editor.toPlainText()

        # Проверка rizin_decompile без None в заголовке
        win._on_worker_finished({
            "type": "rizin_decompile",
            "result": {"success": True, "address_hex": "0x0040", "code": "void f40(void) {}"},
        })
        assert "@ 0x0040" in win.cpp_editor.toPlainText()
        assert "@ None" not in win.cpp_editor.toPlainText()

        # Активация Xref возвращает на вкладку ASM (0)
        win.left_tabs.setCurrentWidget(win.graph_widget)
        win.ai_dock.xref_activated.emit("0x0028")
        assert win.left_tabs.currentIndex() == 0

        config.set("language", "en")
        win.retranslate_ui()
        assert "Graph" in win.left_tabs.tabText(3)
        config.set("theme", "light")
        win.apply_theme()

        win.close()
        win.deleteLater()
        app.processEvents()
    finally:
        config.config_path = orig_path
        config.settings = orig_settings


def test_unreliable_is_entry_flag_does_not_promote_generic_function():
    db = AnalysisDB(mcu_type="atmega328p", architecture="avr")
    db.functions["0x0000"] = FunctionRecord(
        address=0, address_hex="0x0000", original_name="reset_handler", is_entry=True
    )
    db.functions["0x0100"] = FunctionRecord(
        address=0x0100, address_hex="0x0100", original_name="sub_0100", is_entry=True
    )

    graph = build_call_graph(db)
    assert graph.nodes["0x0000"].role == "entry"
    assert graph.nodes["0x0100"].role == "normal"
