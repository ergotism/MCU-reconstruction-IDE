"""Регрессии по исправленным ошибкам анализа, сборки, эмуляции и GUI."""
import json
import os
import subprocess
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from intelhex import IntelHex

from core.analysis.analysis_db import AnalysisDB
from core.analysis.asm_reachability import analyze_asm_reachability, parse_flash_byte_map
from core.analysis.avr_executor import AVRExecutionState
from core.analysis.avr_semantics import execute_alu
from core.analysis.c_skeleton import generate_c_skeleton
from core.analysis.code_tools import find_asm_symbol_line
from core.analysis.signatures import FunctionSignatureRule, SignatureDatabase
from core.analysis.static_analyzer import StaticAnalysisPipeline
from core.backends.avr_backend import AVRBackend, _objdump_machine
from core.cpp_compiler import CppCompiler, find_forbidden_asm_directive, stale_build_reason
from core.emulator.emulator_engine import EmulatorEngine
from core.emulator.picsimlab_controller import PICSimLabController, PICSimLabError
from core.project_manager import ProjectManager
from core.toolchain_finder import ToolchainPaths

# --- сигнатуры и C-скелет -----------------------------------------------------

_TWIN_DELAYS = """
.section .text,"ax",@progbits
.global sub_0000
sub_0000:
    rcall sub_0006  ; 0x0000: 02 d0
    rcall sub_000c  ; 0x0002: 04 d0
    ret             ; 0x0004: 08 95
.global sub_0006
sub_0006:
    dec r24         ; 0x0006: 8a 95
    brne sub_0006   ; 0x0008: f1 f7
    ret             ; 0x000A: 08 95
.global sub_000c
sub_000c:
    dec r24         ; 0x000C: 8a 95
    brne sub_000c   ; 0x000E: f1 f7
    ret             ; 0x0010: 08 95
"""


def _compiler_or_skip() -> CppCompiler:
    compiler = CppCompiler()
    if not (compiler.gpp_path and compiler.objcopy_path):
        pytest.skip("avr-g++ / avr-objcopy не установлены")
    return compiler


def test_one_signature_on_several_functions_keeps_names_unique():
    rule = FunctionSignatureRule(
        name="delay_loop", prototype="void delay_loop(uint8_t n);", category="custom",
        description="задержка", mnemonic_seq=("dec r24", "brne *", "ret"), priority=50,
    )
    db = AnalysisDB(mcu_type="atmega328p", architecture="avr")
    StaticAnalysisPipeline().run(_TWIN_DELAYS, db, mcu_type="atmega328p", signature_db=SignatureDatabase([rule]))
    names = [db.resolve_function_name(address)["name"] for address in db.functions]
    assert {"delay_loop", "delay_loop_2"} <= set(names)
    assert len(names) == len(set(names))
    skeleton = generate_c_skeleton(db, mcu_type="atmega328p")
    assert "delay_loop_2(uint8_t n)" in skeleton


def test_skeleton_with_duplicate_user_names_compiles():
    db = AnalysisDB(mcu_type="atmega328p", architecture="avr")
    StaticAnalysisPipeline().run(_TWIN_DELAYS, db, mcu_type="atmega328p")
    addresses = sorted(db.functions)
    db.set_function_name(addresses[1], "blink", layer="user")
    db.set_function_name(addresses[2], "blink", layer="user")
    skeleton = generate_c_skeleton(db, mcu_type="atmega328p")
    assert " blink(" in skeleton and f"blink_{addresses[2][2:].lower()}(" in skeleton
    built = _compiler_or_skip().check_syntax(skeleton, mcu_type="atmega328p")
    assert built["success"], built.get("error")


# --- CFG, доказательства ветвей и семантика -----------------------------------

def _reachable(body: str) -> set[int]:
    asm = '.section .text,"ax",@progbits\n.global sub_0000\nsub_0000:\n' + body
    return analyze_asm_reachability(asm, [0x0000]).reachable_addresses


_PROVEN_BRANCH = """
    ldi r18, 0x01   ; 0x0000: 21 e0
    cpi r18, 0x01   ; 0x0002: 21 30
check:
    brne other      ; 0x0004: 21 f4
"""


def test_jump_back_into_a_branch_keeps_both_paths():
    reachable = _reachable(_PROVEN_BRANCH + """
    sbrc r0, 0      ; 0x0006: 00 fc
    rjmp check      ; 0x0008: fd cf
    ret             ; 0x000A: 08 95
other:
    ret             ; 0x000C: 08 95
""")
    assert {0x000A, 0x000C} <= reachable


def test_jump_from_dead_code_does_not_block_a_proof():
    reachable = _reachable(_PROVEN_BRANCH + """
    ret             ; 0x0006: 08 95
other:
    ret             ; 0x0008: 08 95
    rjmp check      ; 0x000A: fc cf
""")
    assert 0x0006 in reachable and 0x0008 not in reachable


def test_logic_instruction_does_not_prove_the_carry_flag():
    reachable = _reachable("""
    ldi r18, 0x01   ; 0x0000: 21 e0
    sec             ; 0x0002: 08 94
    and r18, r18    ; 0x0004: 22 23
    brcc other      ; 0x0006: 08 f4
    ret             ; 0x0008: 08 95
other:
    ret             ; 0x000A: 08 95
""")
    assert {0x0008, 0x000A} <= reachable


def test_clr_keeps_carry_for_constant_propagation():
    reachable = _reachable("""
    ldi r24, 0x00   ; 0x0000: 80 e0
    sec             ; 0x0002: 08 94
    eor r25, r25    ; 0x0004: 99 27
    adc r24, r25    ; 0x0006: 89 1f
    cpi r24, 0x01   ; 0x0008: 81 30
    brne other      ; 0x000A: 09 f4
    ret             ; 0x000C: 08 95
other:
    ret             ; 0x000E: 08 95
""")
    assert 0x000C in reachable and 0x000E not in reachable


def test_adc_zero_flag_depends_on_its_result_only():
    assert execute_alu("adc", 0xFF, 0x01, carry_in=0, old_z=0).flags["Z"] == 1
    assert execute_alu("sbc", 0x00, 0x00, carry_in=0, old_z=0).flags["Z"] == 0


def test_executor_follows_absolute_jmp():
    state = AVRExecutionState(pc=0x0100)
    record = {
        "address": "0x0100", "mnemonic": "jmp", "operands": ["target"], "size_bytes": 4,
        "successors": [{"to": "0x0200", "kind": "jump"}],
    }
    assert state.step(record) == 0x0200


def test_repeated_analysis_does_not_grow_the_undo_history():
    db = AnalysisDB(mcu_type="atmega328p", architecture="avr")
    pipeline = StaticAnalysisPipeline()
    pipeline.run(_TWIN_DELAYS, db, mcu_type="atmega328p")
    history = len(db.history_summary(limit=500))
    pipeline.run(_TWIN_DELAYS, db, mcu_type="atmega328p")
    assert len(db.history_summary(limit=500)) == history


# --- хранение базы анализа ----------------------------------------------------

def _project(tmp_path: Path) -> ProjectManager:
    manager = ProjectManager(tmp_path / "ws")
    manager.create_project("P", "atmega328p")
    return manager


def test_unreadable_analysis_db_is_kept_as_a_copy(tmp_path):
    manager = _project(tmp_path)
    path = manager.get_analysis_db_path()
    path.write_text("{ повреждено", encoding="utf-8")
    database = manager.load_analysis_db()
    copies = list(path.parent.glob("analysis_db.corrupt_*.json"))
    assert len(copies) == 1 and copies[0].read_text(encoding="utf-8") == "{ повреждено"
    assert "сохранён" in manager.analysis_db_warning
    manager.save_analysis_db(database)


def test_analysis_db_is_not_overwritten_when_the_copy_fails(tmp_path):
    manager = _project(tmp_path)
    path = manager.get_analysis_db_path()
    path.write_text("{ повреждено", encoding="utf-8")
    with patch("core.project_manager.shutil.copy2", side_effect=OSError("диск полон")):
        database = manager.load_analysis_db()
    with pytest.raises(RuntimeError):
        manager.save_analysis_db(database)
    assert path.read_text(encoding="utf-8") == "{ повреждено"


# --- сборка C++ ---------------------------------------------------------------

def _fake_toolchain(tmp_path: Path) -> CppCompiler:
    gpp, objcopy = tmp_path / "avr-g++", tmp_path / "avr-objcopy"
    gpp.write_text("")
    objcopy.write_text("")
    return CppCompiler(toolchain=ToolchainPaths(avr_gpp=gpp, avr_objcopy=objcopy))


def test_stale_hex_is_detected(tmp_path):
    compiler = _fake_toolchain(tmp_path)
    hex_path = tmp_path / "reconstructed.hex"
    assert stale_build_reason(hex_path)

    def build(cmd, **_kwargs):
        if str(cmd[0]).endswith("avr-objcopy"):
            Path(cmd[-1]).write_text(":0100000000FF\n:00000001FF\n", encoding="ascii")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with patch("core.cpp_compiler.subprocess.run", side_effect=build):
        assert compiler.compile_cpp("int main(){}", hex_path)["success"]
    assert stale_build_reason(hex_path, "int main(){}") is None
    assert stale_build_reason(hex_path, "int main(){ return 1; }")

    with patch("core.cpp_compiler.subprocess.run",
               return_value=subprocess.CompletedProcess([], 1, "", "error: x")):
        assert not compiler.compile_cpp("int main( {", hex_path)["success"]
    assert stale_build_reason(hex_path)


@pytest.mark.parametrize("asm", [
    '.incbin "/etc/passwd"',
    'x: .include "secret.inc"',
    '.macro leak\n.endm',
    'nop $ .incbin "a"',
])
def test_file_reading_assembler_directives_are_found(asm):
    assert find_forbidden_asm_directive(asm)


def test_directive_names_inside_strings_and_comments_are_allowed():
    assert find_forbidden_asm_directive('.string ".incbin"\n; .include "x"\n/* .macro */ nop') is None


@pytest.mark.parametrize("source", [
    '#define FILE_NAME "/etc/hostname"\n#include FILE_NAME\nint main(){}\n',
    '__asm__(".incbi" "n \\"/etc/hostname\\"");\nint main(){}\n',
])
def test_compiler_blocks_reading_foreign_files(tmp_path, source):
    result = _compiler_or_skip().compile_cpp(source, tmp_path / "x.hex")
    assert not result["success"] and result["stage"] == "security_check", result.get("error")


def test_ghidra_gets_a_copy_with_a_neutral_name(tmp_path):
    from core.backends.ghidra_backend import GhidraHeadlessBackend

    firmware = tmp_path / "fw&calc.hex"
    firmware.write_text(":0100000000FF\n:00000001FF\n", encoding="ascii")
    commands = []

    def fake_run(cmd, **_kwargs):
        commands.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, "", "stop")

    with patch("core.backends.ghidra_backend.find_analyze_headless", return_value=tmp_path / "headless"), \
            patch("core.backends.ghidra_backend.subprocess.run", side_effect=fake_run), \
            pytest.raises(RuntimeError):
        GhidraHeadlessBackend().disassemble(firmware, mcu_type="tc1796_ecu")
    imported = Path(commands[0][commands[0].index("-import") + 1])
    assert imported.name == "firmware.hex" and imported.parent != tmp_path


# --- round-trip: таблицы PROGMEM среди кода ------------------------------------

# Слова из таблиц, которые objdump показывает командами других семейств AVR:
# xch, las, lac, lat, des, eijmp, eicall.
_DATA_WORDS = bytes.fromhex("0492 0592 0692 0792 0b94 1994 1995".replace(" ", ""))


@pytest.mark.parametrize("mcu, eind_jumps", [("atmega328p", ".byte"), ("atmega2560", "eijmp")])
def test_instructions_of_other_avr_families_are_emitted_as_bytes(mcu, eind_jumps):
    dump = (
        "   0:\t04 92       \txch\tZ, r0\n"
        "   2:\t0b 94       \tdes\t0x00\n"
        "   4:\t19 94       \teijmp\n"
        "   6:\t08 95       \tret\n"
    )
    asm = AVRBackend(toolchain=ToolchainPaths()).parse_objdump_to_asm(dump, mcu_type=mcu)["asm_text"]
    assert ".byte 0x04, 0x92" in asm and ".byte 0x0b, 0x94" in asm.lower()
    assert ("    eijmp" in asm) is (eind_jumps == "eijmp")


@pytest.mark.parametrize("mcu", ["atmega328p", "atmega2560"])
def test_round_trip_keeps_progmem_data_that_looks_like_foreign_instructions(tmp_path, mcu):
    backend = AVRBackend()
    if not backend.check_tools()[0]:
        pytest.skip("AVR-тулчейн не установлен")
    firmware, rebuilt = tmp_path / "fw.hex", tmp_path / "rebuilt.hex"
    image = IntelHex()
    image.puts(0, bytes.fromhex("0895") + _DATA_WORDS)
    image.write_hex_file(str(firmware))

    result = backend.round_trip_verify(firmware, tmp_path / "fw.asm", rebuilt, mcu)

    assert result["success"], result.get("error")
    assert result["is_verified"]


def test_long_erased_flash_is_one_line_with_the_same_bytes():
    words = ["08 95"] + ["ff ff"] * 100 + ["08 95"] + ["ff ff"] * 3 + ["08 95"]
    mnemonics = {"08 95": "ret", "ff ff": ".word\t0xffff"}
    dump = "".join(f"{i * 2:4x}:\t{word}       \t{mnemonics[word]}\n" for i, word in enumerate(words))
    asm = AVRBackend(toolchain=ToolchainPaths()).parse_objdump_to_asm(dump)["asm_text"]

    assert ".fill 200, 1, 0xff  ; 0x0002: erased flash 0x0002..0x00C9" in asm
    assert asm.count(".byte 0xff, 0xff") == 3  # короткий участок не свёрнут
    expected = bytes.fromhex("".join(word.replace(" ", "") for word in words))
    assert parse_flash_byte_map(asm) == dict(enumerate(expected))
    lines = asm.splitlines()
    assert ".fill" in lines[find_asm_symbol_line(asm, "0x0064") - 1]


def test_round_trip_keeps_erased_gaps(tmp_path):
    backend = AVRBackend()
    if not backend.check_tools()[0]:
        pytest.skip("AVR-тулчейн не установлен")
    firmware = tmp_path / "fw.hex"
    image = IntelHex()
    image.puts(0, bytes.fromhex("0895") + b"\xff" * 1000 + bytes.fromhex("12e00895") + b"\xff" * 64)
    image.write_hex_file(str(firmware))

    result = backend.round_trip_verify(firmware, tmp_path / "fw.asm", tmp_path / "rebuilt.hex", "atmega328p")

    assert result["success"], result.get("error")
    assert result["is_verified"]
    assert (tmp_path / "fw.asm").read_text().count(".fill ") == 2


# Конец образа: половина двухсловной команды и лишний нечётный байт.
_CUT_ENDS = ["0895 0c94", "0895 8091 00", "0895 0c"]


@pytest.mark.parametrize("mcu", ["atmega328p", "atmega4809"])
@pytest.mark.parametrize("image_hex", _CUT_ENDS)
def test_round_trip_keeps_a_cut_instruction_and_an_odd_length(tmp_path, mcu, image_hex):
    backend = AVRBackend()
    if not backend.check_tools()[0]:
        pytest.skip("AVR-тулчейн не установлен")
    expected = bytes.fromhex(image_hex.replace(" ", ""))
    firmware = tmp_path / "fw.bin"
    firmware.write_bytes(expected)

    result = backend.round_trip_verify(firmware, tmp_path / "fw.asm", tmp_path / "rebuilt.bin", mcu)

    assert result["success"], result.get("error")
    assert result["is_verified"], (tmp_path / "fw.asm").read_text()
    assert (tmp_path / "rebuilt.bin").read_bytes() == expected


def test_objdump_gets_the_bfd_number_of_xmega_architectures():
    assert _objdump_machine("avrxmega3") == "avr:103"  # ATmega4809
    assert _objdump_machine("avr6") == "avr6"


# --- эмуляция и внешний стенд -------------------------------------------------

def test_simavr_receives_the_project_frequency(tmp_path):
    engine = EmulatorEngine(toolchain=ToolchainPaths())
    firmware = tmp_path / "fw.hex"
    firmware.write_text(":00000001FF\n", encoding="ascii")
    commands = []

    def fake_run(cmd, **_kwargs):
        commands.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    with patch.object(engine, "_get_simavr_path", return_value=Path("simavr")), \
            patch("core.emulator.emulator_engine.subprocess.run", side_effect=fake_run):
        engine.run_execution(firmware, mcu_type="atmega328p", f_cpu=8_000_000)
    assert commands[0][commands[0].index("-f") + 1] == "8000000"


class _FakeBoard(PICSimLabController):
    def __init__(self, unreadable: frozenset[str] = frozenset()):
        super().__init__()
        self.pins = {"pin[2]": "1", "pin[13]": "0"}
        self.unreadable = unreadable
        self.inputs_at_start: list[str] = []

    def request(self, command: str) -> str:
        verb, *args = command.split()
        if verb == "get":
            if args[0] in self.unreadable:
                raise PICSimLabError("нет ответа")
            return f">{args[0]} = {self.pins[args[0]]}"
        if verb == "set":
            self.pins[args[0]] = args[1]
        return "Ok"

    def launch_and_run(self, executable, firmware_path, expected_mcu):
        self.inputs_at_start.append(self.pins["pin[2]"])
        return {}


_PRESS = [{"name": "press", "set": [{"object": "pin[2]", "value": 0}], "sync_events": 0,
           "observe": ["pin[13]"]}]


def test_scenario_inputs_are_restored_between_runs():
    board = _FakeBoard()
    report = board.compare_firmware_io("picsimlab", "a.hex", "b.hex", "atmega328p", _PRESS)
    assert board.inputs_at_start == ["1", "1"] and board.pins["pin[2]"] == "1"
    assert report["matched_observations"] and not report["inconclusive"]


def test_unrestorable_input_makes_the_comparison_inconclusive():
    board = _FakeBoard(unreadable=frozenset({"pin[2]"}))
    report = board.compare_firmware_io("picsimlab", "a.hex", "b.hex", "atmega328p", _PRESS)
    assert report["inconclusive"] and not report["matched_observations"]
    assert report["unrestored_inputs"] == ["pin[2]"]


@pytest.mark.parametrize("command", [
    "git -c alias.x=!sh x", "git --config-env=alias.x=EVIL x", "git stash -a", "git stash push --all",
])
def test_git_terminal_rejects_shell_aliases_and_stash_all(command):
    from gui.widgets.git_window import parse_and_validate_git_command

    argv, reason = parse_and_validate_git_command(command)
    assert argv is None and reason


def test_git_terminal_still_accepts_safe_leading_flags():
    from gui.widgets.git_window import parse_and_validate_git_command

    assert parse_and_validate_git_command("git --no-pager log --oneline")[1] is None


# --- GUI ----------------------------------------------------------------------

@pytest.fixture
def window(tmp_path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from gui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    win = MainWindow(toolchain=ToolchainPaths(), workspace_dir=tmp_path / "ws")
    yield win
    win.worker = None
    win.close()
    app.processEvents()


def _open_new_project(win) -> Path:
    win.current_project_dir = win.pm.create_project("P", "atmega328p")
    return win.current_project_dir


def test_project_switching_is_disabled_while_a_task_runs(window):
    window._set_pipeline_enabled(False)
    for action in (window.act_m_new, window.act_m_open_proj, window.act_m_open_hex,
                   window.act_t_new, window.act_t_open_proj, window.act_t_open_hex):
        assert not action.isEnabled()
    window._set_pipeline_enabled(True)
    assert window.act_m_new.isEnabled()


def test_analysis_db_edits_wait_for_the_running_task(window):
    window.worker = Mock(isRunning=Mock(return_value=True))
    assert window._analysis_db_busy()
    window._on_asm_bookmark_toggled(1)
    assert not window.analysis_db.can_undo


def test_xref_labels_use_variable_names(window):
    window.analysis_db.set_variable_name("0x0100", "counter", kind="global", layer="user")
    assert window._resolve_addr_label("0x0100") == "counter"


def test_selected_mcu_is_saved_to_the_project(window):
    project = _open_new_project(window)
    window.mcu_selector.setCurrentIndex(window.mcu_selector.findData("atmega2560"))
    metadata = json.loads((project / "project.json").read_text(encoding="utf-8"))
    assert metadata["target_mcu"] == "atmega2560" and metadata["board_id"] is None


def test_ai_reconstruction_asks_before_replacing_cpp(window):
    from PySide6.QtWidgets import QMessageBox

    from gui import main_window as module

    original_get = module.config.get

    def fake_get(key, default=None):
        return "ollama" if key == "ai_provider" else original_get(key, default)

    window.disasm_meta = {"asm_text": "ret"}
    window.cpp_editor.setPlainText("// мой код")
    with patch.object(module.config, "get", side_effect=fake_get), \
            patch.object(window, "_start_worker") as start:
        with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.No):
            window.action_ai_reconstruct()
        start.assert_not_called()
        with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
            window.action_ai_reconstruct()
        start.assert_called_once()


def test_replaced_cpp_is_backed_up(window):
    project = _open_new_project(window)
    window.cpp_editor.setPlainText("// мой код")
    name = window._backup_cpp_before_replace("// новый код")
    assert (project / "reconstructed_src" / name).read_text(encoding="utf-8") == "// мой код"
    assert window._backup_cpp_before_replace("// мой код") == ""


def test_dump_then_disassemble_runs_after_the_worker_is_gone(window, tmp_path):
    from PySide6.QtWidgets import QApplication, QMessageBox

    _open_new_project(window)
    dump = tmp_path / "dump.hex"
    dump.write_text(":0100000000FF\n:00000001FF\n", encoding="ascii")
    result = {"type": "dump_mcu", "temp_output": str(dump), "dump": {"success": True}, "mcu_type": "atmega328p"}
    with patch.object(window, "action_disasm_verify") as disasm, \
            patch.object(QMessageBox, "information"), \
            patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
        window.worker = None
        window._on_worker_finished({"type": "dump_mcu", "result": result, **result})
        QApplication.processEvents()
    disasm.assert_called_once()


@pytest.mark.parametrize("fresh", [True, False])
def test_picsimlab_preselects_only_an_up_to_date_hex(window, fresh):
    from PySide6.QtWidgets import QFileDialog

    project = _open_new_project(window)
    source = window.pm.workspace_dir.parent / "orig.hex"
    source.write_text(":0100000000FF\n:00000001FF\n", encoding="ascii")
    original, _sha = window.pm.save_original_firmware(source)
    built = project / "reconstructed_src" / "reconstructed.hex"
    built.write_text(":00000001FF\n", encoding="ascii")
    state = (built, None if fresh else "HEX устарел")
    with patch.object(window, "_reconstructed_build_state", return_value=state), \
            patch.object(QFileDialog, "getOpenFileName", return_value=("", "")) as dialog:
        window.action_run_picsimlab()
    assert Path(dialog.call_args.args[2]) == (built if fresh else original)


def test_failed_backup_keeps_the_editor_and_says_so(window):
    from PySide6.QtWidgets import QMessageBox

    _open_new_project(window)
    window.current_mcu = "atmega328p"
    window._set_raw_asm((Path(__file__).parent / "fixtures" / "ir_timer_table.asm").read_text(encoding="utf-8"))
    window.cpp_editor.setPlainText("// мой код")
    with patch.object(window.pm, "save_reconstructed_cpp", side_effect=OSError("только чтение")), \
            patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes) as ask, \
            patch.object(QMessageBox, "warning") as warning:
        window.action_generate_cpp_from_ir()
    assert "reconstructed_before_ir_" in ask.call_args.args[2]
    warning.assert_called_once()
    assert window.cpp_editor.toPlainText() == "// мой код"


def test_shared_default_vector_is_bad_interrupt_not_an_isr():
    # RESET и два свободных вектора; общий обработчик — jmp 0
    words = {0x00: "jmp\t0x0c", 0x04: "jmp\t0x14", 0x08: "jmp\t0x14", 0x0C: "eor\tr1, r1",
             0x0E: "rjmp\t.-2", 0x14: "jmp\t0"}
    encoded = {0x00: "0c 94 06 00", 0x04: "0c 94 0a 00", 0x08: "0c 94 0a 00", 0x0C: "11 24",
               0x0E: "ff cf", 0x14: "0c 94 00 00"}
    dump = "".join(f"{a:4x}:\t{encoded[a]}\t{words[a]}\n" for a in sorted(words))
    result = AVRBackend(toolchain=ToolchainPaths()).parse_objdump_to_asm(dump, mcu_type="atmega328p")
    assert "__bad_interrupt:" in result["asm_text"] and "ISR_" not in result["asm_text"]

    db = AnalysisDB(mcu_type="atmega328p", architecture="avr")
    # база, сохранённая старой версией: общий обработчик назван именем вектора
    db.sync_from_disassembly({"functions": [{"name": "ISR_INT0", "address": 0x14}]})
    db.sync_from_disassembly(result)
    assert db.functions["0x0014"].original_name == "__bad_interrupt"
    assert "ISR(" not in generate_c_skeleton(db)
