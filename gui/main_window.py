# gui/main_window.py
import json
import os
import sys
import tempfile
import threading
from pathlib import Path

_curr = Path(__file__).resolve()
ROOT_DIR = _curr.parent.parent
for _p in [_curr] + list(_curr.parents):
    if (_p / "core").exists() and (_p / "core").is_dir():
        ROOT_DIR = _p
        if str(_p) not in sys.path:
            sys.path.insert(0, str(_p))
        break

from PySide6.QtCore import QThread, QTimer, Qt, Signal
from PySide6.QtGui import QGuiApplication, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDockWidget, QFileDialog, QGridLayout, QHBoxLayout,
    QInputDialog, QLabel, QMainWindow, QMenu, QMessageBox, QPushButton,
    QSizePolicy, QSplitter, QTabWidget, QToolBar, QVBoxLayout, QWidget,
)

from core.ai.ai_orchestrator import AIOrchestrator
from core.ai.firmware_agent import FirmwareAgent, apply_proposed_changes
from core.analysis.analysis_db import AnalysisDB, normalize_address
from core.analysis.asm_reachability import analyze_asm_reachability
from core.analysis.avr_hardware_defs import get_hardware_defs
from core.analysis.binary_inspector import BinaryInspector
from core.analysis.c_skeleton import generate_c_skeleton, is_analysis_skeleton_source
from core.analysis.code_tools import (
    extract_asm_label,
    extract_asm_line_address,
    extract_cpp_outline,
    find_asm_symbol_line,
    find_cpp_definition,
)
from core.analysis.device_desc import DeviceDescription, load_device_description
from core.analysis.firmware_diff import FunctionDiffReport, apply_subtraction_to_db
from core.analysis.rizin_importer import apply_rizin_analysis, build_decompiled_bundle
from core.analysis.signatures import SignatureDatabase
from core.analysis.static_analyzer import StaticAnalysisPipeline
from core.analysis.symbol_importer import apply_imported_symbols, import_symbols_file
from core.backends.base_backend import BaseBackend
from core.backends.registry import default_backend_registry
from core.backends.rizin_backend import RizinBackend
from core.behavioral_verifier import BehavioralVerifier
from core.config_manager import config
from core.cpp_compiler import CppCompiler
from core.emulator.emulator_engine import EmulatorEngine
from core.git_tracker import ProjectGitTracker
from core.hardware_manager import HardwareManager
from core.i18n import tr
from core.mcu_profiles import MCU_PROFILES, get_mcu_profile
from core.project_manager import ProjectManager
from core.toolchain_finder import ToolchainFinder, ToolchainPaths

from gui.highlighters import AsmHighlighter, CppHighlighter
from gui.icons import create_app_icon
from gui.theme_manager import get_theme_stylesheet, normalize_theme_name
from gui.widgets.agent_review_dialog import AgentReviewDialog
from gui.widgets.ai_dock import AIDockWidget
from gui.widgets.code_editor import CodeEditor, FindReplaceBar
from gui.widgets.dump_mcu_dialog import DumpMcuDialog
from gui.widgets.firmware_diff_dialog import FirmwareDiffDialog
from gui.widgets.flash_mcu_dialog import FlashMcuDialog
from gui.widgets.git_window import GitWindow
from gui.widgets.picsimlab_io_scenario_dialog import PICSimLabScenarioDialog
from gui.widgets.graph_widget import GraphWidget
from gui.widgets.help_dialog import HelpDialog
from gui.widgets.hex_entropy_widget import HexEntropyWidget
from gui.widgets.serial_dock import SerialDockWidget
from gui.widgets.settings_dialog import SettingsDialog
from gui.widgets.strings_widget import StringsWidget
from gui.widgets.xrefs_dialog import XrefsDialog


class PipelineWorker(QThread):
    progress = Signal(str)
    result_ready = Signal(dict)
    error = Signal(str)

    def __init__(self, action_name: str, progress_msg: str = "", **kwargs):
        super().__init__()
        self.action_name = action_name
        self.progress_msg = progress_msg
        self.kwargs = kwargs
        self.cancel_event = threading.Event()

    def request_cancel(self) -> None:
        self.cancel_event.set()
        self.requestInterruption()

    def run(self):
        try:
            if self.progress_msg:
                self.progress.emit(self.progress_msg)

            if self.action_name == "disasm_verify":
                backend = self.kwargs["backend"]
                res = backend.round_trip_verify(
                    self.kwargs["orig_hex"],
                    self.kwargs["asm_out"],
                    self.kwargs["reasm_hex"],
                    self.kwargs.get("mcu_type", "atmega328p"),
                )
                self.result_ready.emit({
                    "type": "disasm_verify",
                    "backend_name": getattr(backend, "display_name", "backend"),
                    "result": res,
                })

            elif self.action_name == "reasm_verify":
                backend = self.kwargs["backend"]
                res = backend.verify_asm_file(
                    self.kwargs["orig_hex"],
                    self.kwargs["asm_file"],
                    self.kwargs["reasm_hex"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    segments=self.kwargs.get("segments"),
                )
                self.result_ready.emit({"type": "reasm_verify", "result": res})

            elif self.action_name == "ai_reconstruct":
                orchestrator = self.kwargs["orchestrator"]
                res = orchestrator.full_ai_pipeline(
                    self.kwargs["disasm_meta"],
                    self.kwargs.get("mcu_type", "atmega328p"),
                )
                self.result_ready.emit({"type": "ai_reconstruct", "result": res})

            elif self.action_name == "agent_run":
                agent: FirmwareAgent = self.kwargs["agent"]
                working_db: AnalysisDB = self.kwargs["working_db"]
                run_res = agent.run(
                    self.kwargs["goal"],
                    db=working_db,
                    raw_asm=self.kwargs.get("raw_asm", ""),
                    cpp_code=self.kwargs.get("cpp_code", ""),
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    read_only=bool(self.kwargs.get("read_only", False)),
                    inspector=self.kwargs.get("inspector"),
                    conversation_history=self.kwargs.get("conversation_history"),
                    cancel_check=lambda: self.cancel_event.is_set() or self.isInterruptionRequested(),
                    on_event=self.progress.emit,
                )
                self.result_ready.emit({
                    "type": "agent_run",
                    "result": {
                        "run": run_res,
                        "db_dict": working_db.to_dict(),
                        "goal": self.kwargs["goal"],
                        "review": bool(self.kwargs.get("review", False)),
                    },
                })

            elif self.action_name == "static_analyze":
                working_db: AnalysisDB = self.kwargs["working_db"]
                pipeline = StaticAnalysisPipeline()
                report = pipeline.run(
                    self.kwargs["raw_asm"],
                    working_db,
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    board_id=self.kwargs.get("board_id"),
                    f_cpu=self.kwargs.get("f_cpu"),
                    toolchain_bin_dir=self.kwargs.get("toolchain_bin_dir"),
                    inspector=self.kwargs.get("inspector"),
                    device_desc=self.kwargs.get("device_desc"),
                    signature_db=self.kwargs.get("signature_db"),
                    clear_previous_auto=True,
                    cancel_check=lambda: self.cancel_event.is_set() or self.isInterruptionRequested(),
                    progress_cb=self.progress.emit,
                )
                self.result_ready.emit({
                    "type": "static_analyze",
                    "result": {
                        "report": report,
                        "db_dict": working_db.to_dict(),
                    },
                })

            elif self.action_name == "check_syntax":
                compiler = self.kwargs["compiler"]
                res = compiler.check_syntax(
                    self.kwargs["cpp_code"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    f_cpu=self.kwargs.get("f_cpu"),
                )
                self.result_ready.emit({"type": "check_syntax", "result": res})

            elif self.action_name == "rizin_decompile":
                rz = RizinBackend(custom_rizin_path=self.kwargs.get("custom_rizin_path"))
                res = rz.decompile_function(
                    self.kwargs["firmware_path"],
                    int(self.kwargs["address"]),
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                )
                self.result_ready.emit({"type": "rizin_decompile", "result": res})

            elif self.action_name == "rizin_import":
                rz = RizinBackend(custom_rizin_path=self.kwargs.get("custom_rizin_path"))
                res = rz.analyze_firmware(
                    self.kwargs["firmware_path"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    include_vars=True,
                    include_xrefs=True,
                    include_decompile=bool(self.kwargs.get("include_decompile", False)),
                )
                self.result_ready.emit({
                    "type": "rizin_import",
                    "result": res,
                    "include_decompile": bool(self.kwargs.get("include_decompile", False)),
                })

            elif self.action_name == "compile_cpp":
                compiler = self.kwargs["compiler"]
                res = compiler.compile_cpp(
                    self.kwargs["cpp_code"],
                    self.kwargs["output_hex"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    f_cpu=self.kwargs.get("f_cpu"),
                )
                self.result_ready.emit({"type": "compile_cpp", "result": res})

            elif self.action_name == "picsimlab_run":
                from core.emulator.picsimlab_controller import PICSimLabController
                controller = PICSimLabController(
                    host=self.kwargs.get("host", "127.0.0.1"),
                    port=int(self.kwargs.get("port", 5000)),
                    timeout=float(self.kwargs.get("timeout", 2.0)),
                )
                res = controller.launch_and_run(
                    self.kwargs.get("executable", ""),
                    self.kwargs["firmware_path"],
                    self.kwargs.get("mcu_type", "atmega328p"),
                )
                self.result_ready.emit({"type": "picsimlab_run", "result": res})

            elif self.action_name == "picsimlab_io_inventory":
                from core.emulator.picsimlab_controller import PICSimLabController
                controller = PICSimLabController(
                    host=self.kwargs.get("host", "127.0.0.1"),
                    port=int(self.kwargs.get("port", 5000)),
                    timeout=float(self.kwargs.get("timeout", 2.0)),
                )
                res = controller.get_io_inventory()
                self.result_ready.emit({"type": "picsimlab_io_inventory", "result": res})

            elif self.action_name == "picsimlab_compare_io":
                from core.emulator.picsimlab_controller import PICSimLabController
                controller = PICSimLabController(
                    host=self.kwargs.get("host", "127.0.0.1"),
                    port=int(self.kwargs.get("port", 5000)),
                    timeout=float(self.kwargs.get("timeout", 2.0)),
                )
                res = controller.compare_firmware_io(
                    self.kwargs.get("executable", ""),
                    self.kwargs["original_hex"],
                    self.kwargs["reconstructed_hex"],
                    self.kwargs.get("mcu_type", "atmega328p"),
                    self.kwargs["steps"],
                )
                self.result_ready.emit({"type": "picsimlab_compare_io", "result": res})

            elif self.action_name == "verify_io":
                verifier = self.kwargs["verifier"]
                res = verifier.verify_io_equivalence(
                    self.kwargs["orig_hex"],
                    self.kwargs["rec_hex"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                )
                self.result_ready.emit({"type": "verify_io", "result": res})

            elif self.action_name == "dump_mcu":
                hw: HardwareManager = self.kwargs["hardware"]
                port = self.kwargs["port"]
                mcu_type = self.kwargs["mcu_type"]
                programmer = self.kwargs["programmer"]
                baudrate = int(self.kwargs["baudrate"])
                check_sec = bool(self.kwargs.get("check_security", False))
                dump_eeprom_flag = bool(self.kwargs.get("dump_eeprom", False))
                touch_1200 = bool(self.kwargs.get("touch_1200_bps", False))
                tmp_out = Path(self.kwargs["temp_output"])
                tmp_eeprom = Path(self.kwargs["temp_eeprom"]) if self.kwargs.get("temp_eeprom") else None

                resolved_port = None
                touch_warnings: list[str] = []
                if touch_1200:
                    self.progress.emit(f"1200-bps сброс платы на {port}...")
                    t_res = hw.trigger_1200bps_touch(port)
                    if not t_res.get("success"):
                        self.result_ready.emit({
                            "type": "dump_mcu",
                            "result": {
                                "dump": {"success": False, "error": t_res.get("error", "Ошибка 1200-bps touch.")},
                                "security": None,
                                "eeprom": None,
                                "temp_output": str(tmp_out),
                                "temp_eeprom": str(tmp_eeprom) if tmp_eeprom else "",
                                "mcu_type": mcu_type,
                            },
                        })
                        return
                    resolved_port = str(t_res["port"])
                    if t_res.get("warning"):
                        touch_warnings.append(str(t_res["warning"]))

                security_res = None
                if check_sec:
                    security_res = hw.read_mcu_security_and_fuses(
                        port=port,
                        mcu_type=mcu_type,
                        programmer=programmer,
                        baudrate=baudrate,
                        include_fuses=True,
                        resolved_port=resolved_port,
                    )

                dump_res = hw.dump_flash(
                    port=port,
                    output_path=tmp_out,
                    mcu_type=mcu_type,
                    programmer=programmer,
                    baudrate=baudrate,
                    resolved_port=resolved_port,
                )

                eeprom_res = None
                if dump_res.get("success") and dump_eeprom_flag and tmp_eeprom is not None:
                    self.progress.emit("Чтение EEPROM через avrdude...")
                    eeprom_res = hw.dump_eeprom(
                        port=port,
                        output_path=tmp_eeprom,
                        mcu_type=mcu_type,
                        programmer=programmer,
                        baudrate=baudrate,
                        resolved_port=resolved_port,
                    )

                self.result_ready.emit({
                    "type": "dump_mcu",
                    "result": {
                        "dump": dump_res,
                        "security": security_res,
                        "eeprom": eeprom_res,
                        "touch_warnings": touch_warnings,
                        "temp_output": str(tmp_out),
                        "temp_eeprom": str(tmp_eeprom) if tmp_eeprom else "",
                        "mcu_type": mcu_type,
                        "board_id": self.kwargs.get("board_id"),
                        "f_cpu": self.kwargs.get("f_cpu"),
                    },
                })

            elif self.action_name == "flash_mcu":
                hw = self.kwargs["hardware"]
                res = hw.flash_firmware(
                    port=self.kwargs["port"],
                    firmware_path=self.kwargs["firmware_path"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    programmer=self.kwargs.get("programmer", "arduino"),
                    baudrate=int(self.kwargs.get("baudrate", 115200)),
                    verify=bool(self.kwargs.get("verify", True)),
                    disable_auto_erase=self.kwargs.get("disable_auto_erase"),
                    bootloader_size=self.kwargs.get("bootloader_size"),
                    allow_bootloader_overwrite=bool(self.kwargs.get("allow_bootloader_overwrite", False)),
                    touch_1200_bps=bool(self.kwargs.get("touch_1200_bps", False)),
                )
                self.result_ready.emit({
                    "type": "flash_mcu",
                    "result": {
                        "flash": res,
                        "mcu_type": self.kwargs.get("mcu_type", "atmega328p"),
                        "firmware_name": Path(self.kwargs["firmware_path"]).name,
                    },
                })

        except Exception as e:
            self.error.emit(str(e))


class MainWindow(QMainWindow):
    def __init__(self, toolchain: ToolchainPaths | None = None, workspace_dir: str | Path | None = None):
        super().__init__()
        self.setWindowTitle(tr("app_title"))
        self.setWindowIcon(create_app_icon(128))
        self.resize(1380, 860)

        ws = Path(workspace_dir) if workspace_dir is not None else (ROOT_DIR / "workspace")
        self.pm = ProjectManager(workspace_dir=ws)

        self.current_project_dir: Path | None = None
        saved_mcu = str(config.get("default_mcu", "atmega328p"))
        self.current_mcu: str = saved_mcu if saved_mcu in MCU_PROFILES else "atmega328p"
        prof = get_mcu_profile(self.current_mcu) or {}
        self.current_board_id: str | None = None
        self.current_f_cpu: int = int(prof.get("f_cpu", 16_000_000))
        self.analysis_db = AnalysisDB(
            mcu_type=self.current_mcu,
            architecture=str(prof.get("architecture", "avr")),
        )
        self._raw_asm_cache: str = ""
        self._overlay_enabled: bool = False
        self._asm_verbosity: str = str(config.get("analysis_verbosity", "compact"))
        if self._asm_verbosity not in ("compact", "verbose"):
            self._asm_verbosity = "compact"
        self._asm_substitute: bool = bool(config.get("analysis_substitute_operands", False))
        self._asm_hide_auto: bool = bool(config.get("analysis_hide_auto", False))
        self._nav_back: list[int] = []
        self._nav_forward: list[int] = []
        self.disasm_meta: dict | None = None
        self.binary_inspector: BinaryInspector | None = None
        self._device_desc: DeviceDescription | None = None
        self._signature_db: SignatureDatabase | None = None
        self.git_tracker: ProjectGitTracker | None = None
        self.agent_history: list[dict[str, str]] = []
        self.worker: PipelineWorker | None = None
        self._pipeline_actions: list = []
        self._pending_disasm_after_dump = False

        self.toolchain = toolchain or self._discover_toolchain()
        self.backend: BaseBackend
        self._backend_ready: bool = False
        self._backend_missing: list[str] = []
        self._init_services()

        self._init_menu()
        self._init_ui()
        self._update_backend_status_label()
        self._refresh_analysis_views()
        self.apply_theme()

    @staticmethod
    def _discover_toolchain(force_refresh: bool = False) -> ToolchainPaths:
        return ToolchainFinder.find_all_tools(
            custom_bin_dir=config.get("custom_toolchain_dir") or None,
            custom_avrdude_path=config.get("custom_avrdude_path") or None,
            custom_simavr_path=config.get("custom_simavr_path") or None,
            force_refresh=force_refresh,
        )

    @staticmethod
    def _extra_backend_paths() -> dict[str, str | None]:
        return {
            "custom_toolchain_dir": config.get("custom_toolchain_dir") or None,
            "custom_arm_toolchain_dir": config.get("custom_arm_toolchain_dir") or None,
            "custom_rizin_path": config.get("custom_rizin_path") or None,
            "custom_ghidra_dir": config.get("custom_ghidra_dir") or None,
        }

    def _select_backend(self) -> None:
        preferred = str(config.get("preferred_backend", "auto"))
        try:
            self.backend, self._backend_ready, self._backend_missing = (
                default_backend_registry.select_for_mcu(
                    self.current_mcu,
                    preferred=preferred,
                    toolchain=self.toolchain,
                    extra_paths=self._extra_backend_paths(),
                )
            )
        except Exception:
            self.backend, self._backend_ready, self._backend_missing = (
                default_backend_registry.select_for_mcu(
                    self.current_mcu,
                    preferred="auto",
                    toolchain=self.toolchain,
                    extra_paths=self._extra_backend_paths(),
                )
            )

    def _init_services(self) -> None:
        self._select_backend()
        self.compiler = CppCompiler(toolchain=self.toolchain)
        self.verifier = BehavioralVerifier(EmulatorEngine(toolchain=self.toolchain))
        self.hardware = HardwareManager(
            avrdude_path=str(self.toolchain.avrdude) if self.toolchain.avrdude else "avrdude",
            avrdude_conf=self.toolchain.avrdude_conf,
        )
        self.orchestrator = self._build_orchestrator()

    @staticmethod
    def _build_orchestrator() -> AIOrchestrator:
        provider = str(config.get("ai_provider", "offline")).strip().lower()
        api_key = None if provider in ("ollama", "offline") else (config.get(f"{provider}_api_key") or None)
        return AIOrchestrator(
            api_key=api_key,
            model_name=str(config.get("ai_model", "gpt-4o-mini")),
            custom_api_base=config.get("custom_api_base") or None,
            provider=provider,
            local_only=bool(config.get("local_only", False)),
            timeout=float(config.get("ai_timeout", 60)),
        )

    def _build_firmware_agent(self) -> FirmwareAgent:
        mode = str(config.get("agent_mode", "auto"))
        max_steps = int(config.get("agent_max_steps", 12))
        return FirmwareAgent(
            orchestrator=self.orchestrator,
            max_steps=max_steps,
            mode=mode,  # type: ignore[arg-type]
        )

    def _init_menu(self):
        menu = self.menuBar()

        self.file_menu = menu.addMenu(tr("menu_file"))
        self.act_m_new = self.file_menu.addAction(tr("btn_new_project"), self.action_new_project)
        self.act_m_open_proj = self.file_menu.addAction(tr("btn_open_project"), self.action_open_project)
        self.act_m_open_hex = self.file_menu.addAction(tr("btn_open_hex"), self.action_open_hex)
        self.act_m_dump = self.file_menu.addAction(tr("btn_dump_mcu"), self.action_dump_mcu)
        self.act_m_flash = self.file_menu.addAction(tr("btn_flash_mcu"), self.action_flash_mcu)
        self.file_menu.addSeparator()
        self.act_m_exit = self.file_menu.addAction(tr("menu_exit"), self.close)

        self.edit_menu = menu.addMenu(tr("menu_edit"))
        self.act_m_undo = self.edit_menu.addAction(tr("btn_undo_analysis"), self.action_undo_analysis)
        self.act_m_undo.setShortcut(QKeySequence("Ctrl+Alt+Z"))
        self.act_m_undo.setEnabled(False)
        self.act_m_redo = self.edit_menu.addAction(tr("btn_redo_analysis"), self.action_redo_analysis)
        self.act_m_redo.setShortcut(QKeySequence("Ctrl+Alt+Y"))
        self.act_m_redo.setEnabled(False)
        self.edit_menu.addSeparator()
        self.act_m_find = self.edit_menu.addAction("Найти в редакторе", lambda: self._open_active_find(False))
        self.act_m_replace = self.edit_menu.addAction("Найти и заменить (C++)", lambda: self._open_active_find(True))
        self.act_m_goto = self.edit_menu.addAction("Перейти к строке / адресу...", self._open_active_goto)
        self.edit_menu.addSeparator()
        self.act_m_clear_auto = self.edit_menu.addAction(tr("btn_clear_auto"), self.action_clear_auto_layer)

        self.tools_menu = menu.addMenu(tr("menu_tools"))
        self.act_m_disasm = self.tools_menu.addAction(tr("btn_disasm_verify"), self.action_disasm_verify)
        self.act_m_static = self.tools_menu.addAction(tr("btn_static_analyze"), self.action_static_analyze)
        self.act_m_reachability = self.tools_menu.addAction(
            "Область достижимости ASM…", self.action_analyze_reachability
        )
        self.act_m_reasm = self.tools_menu.addAction(tr("btn_reasm_verify"), self.action_reasm_verify)
        self.act_m_ai = self.tools_menu.addAction(tr("btn_ai_reconstruct"), self.action_ai_reconstruct)
        self.act_m_compile = self.tools_menu.addAction(tr("btn_compile_cpp"), self.action_compile_cpp)
        self.act_m_syntax = self.tools_menu.addAction(tr("btn_check_syntax"), self.action_check_cpp_syntax)
        self.act_m_verify_io = self.tools_menu.addAction(tr("btn_verify_io"), self.action_verify_io)
        self.act_m_picsimlab = self.tools_menu.addAction("Запустить HEX в PICSimLab…", self.action_run_picsimlab)
        self.act_m_picsimlab_inventory = self.tools_menu.addAction("Показать I/O-объекты PICSimLab…", self.action_show_picsimlab_io)
        self.act_m_picsimlab_io = self.tools_menu.addAction("Сравнить поведение прошивок в PICSimLab…", self.action_compare_io_picsimlab)
        self.tools_menu.addSeparator()
        self.act_m_import_sym = self.tools_menu.addAction(tr("btn_import_symbols"), self.action_import_symbols)
        self.act_m_load_desc = self.tools_menu.addAction(tr("btn_load_device_desc"), self.action_load_device_desc)
        self.act_m_load_sigs = self.tools_menu.addAction(tr("btn_load_signatures"), self.action_load_signatures)
        self.act_m_fw_diff = self.tools_menu.addAction(tr("btn_firmware_diff"), self.action_firmware_diff)
        self.act_m_rizin_import = self.tools_menu.addAction(tr("btn_rizin_import"), self.action_rizin_import)
        self.tools_menu.addSeparator()
        self.act_m_git = self.tools_menu.addAction(tr("btn_open_git"), self.action_open_git_window)
        self.act_m_git.setShortcut(QKeySequence("Ctrl+Shift+G"))
        self.act_m_git_term = self.tools_menu.addAction(tr("btn_git_terminal"), self.action_open_git_terminal)

        self._pipeline_actions.extend([
            self.act_m_dump,
            self.act_m_flash,
            self.act_m_disasm,
            self.act_m_static,
            self.act_m_reasm,
            self.act_m_ai,
            self.act_m_compile,
            self.act_m_syntax,
            self.act_m_verify_io,
            self.act_m_picsimlab,
            self.act_m_picsimlab_inventory,
            self.act_m_picsimlab_io,
        ])

        self.act_m_settings = menu.addAction(tr("menu_settings"), self.open_settings)
        self.act_m_help = menu.addAction(tr("menu_help"), self.open_help)

    def _init_ui(self):
        theme_name = normalize_theme_name(str(config.get("theme", "dark")))
        splitter = QSplitter(Qt.Orientation.Horizontal)

        asm_container = QWidget()
        asm_lay = QVBoxLayout(asm_container)
        asm_lay.setContentsMargins(0, 0, 0, 0)
        asm_lay.setSpacing(2)
        asm_header = QHBoxLayout()
        asm_header.setContentsMargins(4, 2, 6, 0)
        asm_header.setSpacing(4)
        self.lbl_tab_asm = QLabel(tr("tab_asm"))
        self.lbl_tab_asm.setToolTip("Ассемблерный листинг с комментариями (GNU ASM)")
        self.lbl_tab_asm.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.btn_nav_back = QPushButton("←")
        self.btn_nav_back.setFixedWidth(24)
        self.btn_nav_back.setToolTip("Назад по истории переходов (Alt+Left)")
        self.btn_nav_back.setEnabled(False)
        self.btn_nav_back.clicked.connect(self._nav_asm_back)
        self.btn_nav_fwd = QPushButton("→")
        self.btn_nav_fwd.setFixedWidth(24)
        self.btn_nav_fwd.setToolTip("Вперёд по истории переходов (Alt+Right)")
        self.btn_nav_fwd.setEnabled(False)
        self.btn_nav_fwd.clicked.connect(self._nav_asm_forward)
        self.btn_asm_find = QPushButton("Найти")
        self.btn_asm_find.setStyleSheet("padding: 1px 6px; font-size: 11px;")
        self.btn_asm_find.setToolTip("Поиск по ASM (Ctrl+F)")
        self.btn_asm_find.clicked.connect(lambda: self.asm_find_bar.open_bar(replace=False))
        self.btn_asm_goto = QPushButton("Перейти")
        self.btn_asm_goto.setStyleSheet("padding: 1px 6px; font-size: 11px;")
        self.btn_asm_goto.setToolTip("Перейти к строке, 0x-адресу или метке (Ctrl+G)")
        self.btn_asm_goto.clicked.connect(lambda: self._open_goto_dialog(is_cpp=False))
        self.btn_asm_export = QPushButton(tr("btn_export_renamed_asm"))
        self.btn_asm_export.setStyleSheet("padding: 1px 6px; font-size: 11px;")
        self.btn_asm_export.setToolTip("Экспортировать текущий ASM (с аннотациями и подменами) в отдельный файл")
        self.btn_asm_export.clicked.connect(self.action_export_renamed_asm)
        self.btn_save_asm = QPushButton(tr("btn_save_asm"))
        self.btn_save_asm.setStyleSheet("padding: 1px 6px; font-size: 11px;")
        self.btn_save_asm.clicked.connect(self.action_save_asm)
        asm_header.addWidget(self.btn_nav_back)
        asm_header.addWidget(self.btn_nav_fwd)
        asm_header.addWidget(self.lbl_tab_asm, 1)
        asm_header.addWidget(self.btn_asm_find)
        asm_header.addWidget(self.btn_asm_goto)
        asm_header.addWidget(self.btn_asm_export)
        asm_header.addWidget(self.btn_save_asm)
        asm_lay.addLayout(asm_header)

        asm_header2 = QGridLayout()
        asm_header2.setContentsMargins(4, 0, 6, 2)
        asm_header2.setHorizontalSpacing(6)
        asm_header2.setVerticalSpacing(2)
        self.chk_overlay = QCheckBox(tr("btn_overlay_annotations"))
        self.chk_overlay.setStyleSheet("font-size: 11px;")
        self.chk_overlay.setToolTip(
            "Показать комментарии и переименования из AnalysisDB (режим чтения; "
            "клавиши: N, ;, :, X, Enter, P)"
        )
        self.chk_overlay.toggled.connect(self._on_overlay_toggled)
        self.cmb_verbosity = QComboBox()
        self.cmb_verbosity.addItem(tr("verbosity_compact"), "compact")
        self.cmb_verbosity.addItem(tr("verbosity_verbose"), "verbose")
        self.cmb_verbosity.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.cmb_verbosity.setMinimumContentsLength(6)
        v_idx = self.cmb_verbosity.findData(self._asm_verbosity)
        self.cmb_verbosity.setCurrentIndex(v_idx if v_idx >= 0 else 0)
        self.cmb_verbosity.setToolTip("Детализация комментариев автоанализа")
        self.cmb_verbosity.setEnabled(False)
        self.cmb_verbosity.currentIndexChanged.connect(self._on_asm_view_options_changed)
        self.chk_substitute = QCheckBox(tr("chk_substitute_operands"))
        self.chk_substitute.setStyleSheet("font-size: 11px;")
        self.chk_substitute.setChecked(self._asm_substitute)
        self.chk_substitute.setToolTip(
            "Визуально подменять адреса SFR/RAM и имена функций в overlay (firmware.asm не меняется)"
        )
        self.chk_substitute.setEnabled(False)
        self.chk_substitute.toggled.connect(self._on_asm_view_options_changed)
        self.chk_hide_auto = QCheckBox(tr("chk_hide_auto"))
        self.chk_hide_auto.setStyleSheet("font-size: 11px;")
        self.chk_hide_auto.setChecked(self._asm_hide_auto)
        self.chk_hide_auto.setToolTip("Временно скрыть слой [AUTO]")
        self.chk_hide_auto.setEnabled(False)
        self.chk_hide_auto.toggled.connect(self._on_asm_view_options_changed)
        asm_header2.addWidget(self.chk_overlay, 0, 0)
        asm_header2.addWidget(self.cmb_verbosity, 0, 1)
        asm_header2.addWidget(self.chk_substitute, 1, 0)
        asm_header2.addWidget(self.chk_hide_auto, 1, 1)
        asm_header2.setColumnStretch(2, 1)
        asm_lay.addLayout(asm_header2)

        self.asm_editor = CodeEditor(theme_name=theme_name, comment_prefix=";")
        self.asm_editor.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.asm_editor.customContextMenuRequested.connect(self._show_asm_context_menu)
        self.asm_find_bar = FindReplaceBar(self.asm_editor, asm_container)
        asm_lay.addWidget(self.asm_find_bar)
        self.asm_editor.find_requested.connect(lambda _rep: self.asm_find_bar.open_bar(replace=False))
        self.asm_editor.goto_dialog_requested.connect(lambda: self._open_goto_dialog(is_cpp=False))
        self.asm_editor.goto_requested.connect(self._jump_to_asm_target)
        self.asm_editor.overlay_shortcut_requested.connect(self._on_asm_overlay_shortcut)
        self.asm_editor.bookmark_toggled.connect(self._on_asm_bookmark_toggled)
        self.asm_highlighter = AsmHighlighter(self.asm_editor.document(), theme_name=theme_name)
        asm_lay.addWidget(self.asm_editor, 1)

        QShortcut(QKeySequence("Alt+Left"), self.asm_editor, activated=self._nav_asm_back)
        QShortcut(QKeySequence("Alt+Right"), self.asm_editor, activated=self._nav_asm_forward)
        QShortcut(QKeySequence("Alt+N"), self.asm_editor, activated=self._asm_rename_at_cursor)
        QShortcut(QKeySequence("Alt+;"), self.asm_editor, activated=lambda: self._asm_edit_comment_at_cursor("eol"))

        self.strings_widget = StringsWidget(self)
        self.strings_widget.string_selected.connect(self._jump_to_hex)
        self.hex_entropy_widget = HexEntropyWidget(self)
        self.graph_widget = GraphWidget(self, theme_name=theme_name)
        self.graph_widget.address_selected.connect(self._jump_to_asm_target)

        self.left_tabs = QTabWidget(self)
        self.left_tabs.setUsesScrollButtons(True)
        self.left_tabs.setElideMode(Qt.TextElideMode.ElideRight)
        self.left_tabs.setMinimumWidth(280)
        self.left_tabs.addTab(asm_container, tr("tab_asm"))
        self.left_tabs.setTabToolTip(0, "Ассемблерный листинг с комментариями (GNU ASM)")
        self.left_tabs.addTab(self.strings_widget, tr("tab_strings"))
        self.left_tabs.addTab(self.hex_entropy_widget, tr("tab_hex_entropy"))
        self.left_tabs.addTab(self.graph_widget, tr("tab_graph"))
        splitter.addWidget(self.left_tabs)

        cpp_container = QWidget()
        cpp_container.setMinimumWidth(260)
        cpp_lay = QVBoxLayout(cpp_container)
        cpp_lay.setContentsMargins(0, 0, 0, 0)
        cpp_lay.setSpacing(2)
        cpp_header1 = QHBoxLayout()
        cpp_header1.setContentsMargins(4, 2, 6, 0)
        cpp_header1.setSpacing(4)
        self.lbl_tab_cpp = QLabel(tr("tab_cpp"))
        self.lbl_tab_cpp.setToolTip("Реконструированный код C/C++")
        self.lbl_tab_cpp.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.cpp_outline_combo = QComboBox()
        self.cpp_outline_combo.setMinimumWidth(90)
        self.cpp_outline_combo.setMaximumWidth(240)
        self.cpp_outline_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.cpp_outline_combo.setMinimumContentsLength(10)
        self.cpp_outline_combo.setToolTip("Быстрый переход к функции / ISR / структуре в C++")
        self.cpp_outline_combo.addItem("(оглавление)", -1)
        self.cpp_outline_combo.activated.connect(self._on_cpp_outline_selected)
        cpp_header1.addWidget(self.lbl_tab_cpp, 1)
        cpp_header1.addWidget(self.cpp_outline_combo, 2)
        cpp_lay.addLayout(cpp_header1)

        cpp_header2 = QHBoxLayout()
        cpp_header2.setContentsMargins(4, 0, 6, 2)
        cpp_header2.setSpacing(4)
        self.btn_cpp_find = QPushButton("Найти")
        self.btn_cpp_find.setStyleSheet("padding: 1px 6px; font-size: 11px;")
        self.btn_cpp_find.setToolTip("Найти и заменить (Ctrl+F / Ctrl+H)")
        self.btn_cpp_find.clicked.connect(lambda: self.cpp_find_bar.open_bar(replace=True))
        self.btn_cpp_syntax = QPushButton(tr("btn_check_syntax"))
        self.btn_cpp_syntax.setStyleSheet("padding: 1px 6px; font-size: 11px;")
        self.btn_cpp_syntax.setToolTip("Быстрая проверка синтаксиса (avr-g++ -fsyntax-only)")
        self.btn_cpp_syntax.clicked.connect(self.action_check_cpp_syntax)
        self.btn_cpp_skeleton = QPushButton(tr("btn_c_skeleton"))
        self.btn_cpp_skeleton.setStyleSheet("padding: 1px 6px; font-size: 11px;")
        self.btn_cpp_skeleton.setToolTip("Сгенерировать компилируемый оффлайн-скелет C/C++ из AnalysisDB")
        self.btn_cpp_skeleton.clicked.connect(self.action_generate_c_skeleton)
        self.btn_save_cpp = QPushButton(tr("btn_save_cpp"))
        self.btn_save_cpp.setStyleSheet("padding: 1px 6px; font-size: 11px;")
        self.btn_save_cpp.clicked.connect(self.action_save_cpp)
        cpp_header2.addWidget(self.btn_cpp_find)
        cpp_header2.addWidget(self.btn_cpp_syntax)
        cpp_header2.addWidget(self.btn_cpp_skeleton)
        cpp_header2.addStretch()
        cpp_header2.addWidget(self.btn_save_cpp)
        cpp_lay.addLayout(cpp_header2)
        self.cpp_editor = CodeEditor(theme_name=theme_name, comment_prefix="//")
        self.cpp_find_bar = FindReplaceBar(self.cpp_editor, cpp_container)
        cpp_lay.addWidget(self.cpp_find_bar)
        self.cpp_editor.find_requested.connect(lambda rep: self.cpp_find_bar.open_bar(replace=rep))
        self.cpp_editor.goto_dialog_requested.connect(lambda: self._open_goto_dialog(is_cpp=True))
        self.cpp_editor.goto_requested.connect(self._goto_cpp_symbol)
        self.cpp_highlighter = CppHighlighter(self.cpp_editor.document(), theme_name=theme_name)
        cpp_lay.addWidget(self.cpp_editor, 1)
        self._cpp_outline_timer = QTimer(self)
        self._cpp_outline_timer.setSingleShot(True)
        self._cpp_outline_timer.setInterval(250)
        self._cpp_outline_timer.timeout.connect(self._refresh_cpp_outline)
        self.cpp_editor.textChanged.connect(self._cpp_outline_timer.start)
        splitter.addWidget(cpp_container)

        splitter.setSizes([480, 440])
        self.setCentralWidget(splitter)

        self.dock_terminal = SerialDockWidget(self, theme_name=theme_name)
        self.dock_terminal.setWindowTitle(tr("dock_terminal"))
        self.dock_terminal.setObjectName("dock_terminal")
        self.serial_dock = self.dock_terminal
        self.addDockWidget(Qt.DockWidgetArea.BottomDockWidgetArea, self.dock_terminal)

        self.ai_dock = AIDockWidget(self, theme_name=theme_name)
        self.ai_dock.run_agent_requested.connect(self._on_dock_run_agent)
        self.ai_dock.stop_agent_requested.connect(self.action_stop_agent)
        self.ai_dock.clear_agent_requested.connect(self.action_clear_agent_chat)
        self.ai_dock.undo_requested.connect(self.action_undo_analysis)
        self.ai_dock.redo_requested.connect(self.action_redo_analysis)
        self.ai_dock.promote_symbol_requested.connect(self.action_promote_symbol)
        self.ai_dock.symbol_activated.connect(self._jump_to_asm_target)
        self.ai_dock.finding_activated.connect(self._jump_to_asm_target)
        self.ai_dock.xref_activated.connect(self._jump_to_asm_target)

        self.dock_ai = QDockWidget(tr("dock_ai"), self)
        self.dock_ai.setWidget(self.ai_dock)
        self.dock_ai.setObjectName("dock_ai")
        self.addDockWidget(Qt.DockWidgetArea.RightDockWidgetArea, self.dock_ai)

        # Отдельное немодальное окно Git (доступно всегда — с AI и без AI)
        self.git_window = GitWindow(self)
        self.git_widget = self.git_window.git_widget
        self.git_widget.file_restored.connect(self._on_git_file_restored)
        self.git_widget.request_save_before_commit.connect(self._save_all_editors_for_git)

        toolbar = QToolBar("Файл и МК")
        toolbar.setObjectName("toolbar_main")
        toolbar.setStyleSheet("QToolButton { padding: 3px 6px; font-size: 11px; }")
        self.addToolBar(toolbar)

        self.act_t_new = toolbar.addAction(tr("btn_new_project"), self.action_new_project)
        self.act_t_open_proj = toolbar.addAction(tr("btn_open_project"), self.action_open_project)
        self.act_t_open_hex = toolbar.addAction(tr("btn_open_hex"), self.action_open_hex)
        self.act_t_dump = toolbar.addAction(tr("btn_dump_mcu"), self.action_dump_mcu)
        self.act_t_flash = toolbar.addAction(tr("btn_flash_mcu"), self.action_flash_mcu)
        toolbar.addSeparator()

        self.mcu_selector = QComboBox()
        self.mcu_selector.setToolTip("Целевой профиль МК / ЭБУ")
        self.mcu_selector.setMaximumWidth(175)
        for key, prof in MCU_PROFILES.items():
            short = f"{key} ({prof.get('architecture', '')})"
            self.mcu_selector.addItem(short, key)
        idx = self.mcu_selector.findData(self.current_mcu)
        if idx >= 0:
            self.mcu_selector.setCurrentIndex(idx)
        self.mcu_selector.currentIndexChanged.connect(self._on_mcu_changed)
        toolbar.addWidget(self.mcu_selector)
        toolbar.addSeparator()
        self.act_t_git = toolbar.addAction(tr("btn_open_git"), self.action_open_git_window)
        self.act_t_settings = toolbar.addAction(tr("btn_settings"), self.open_settings)

        self.btn_toggle_terminal = QPushButton("⌨")
        self.btn_toggle_terminal.setObjectName("dockToggleBtn")
        self.btn_toggle_terminal.setToolTip(tr("dock_terminal"))
        self.btn_toggle_terminal.setFixedSize(26, 26)
        self.btn_toggle_terminal.setCheckable(True)
        self.btn_toggle_terminal.setChecked(True)
        self.btn_toggle_terminal.clicked.connect(self._toggle_terminal_dock)
        toolbar.addWidget(self.btn_toggle_terminal)

        self.btn_toggle_ai = QPushButton("🧠")
        self.btn_toggle_ai.setObjectName("dockToggleBtn")
        self.btn_toggle_ai.setToolTip(tr("dock_ai"))
        self.btn_toggle_ai.setFixedSize(26, 26)
        self.btn_toggle_ai.setCheckable(True)
        self.btn_toggle_ai.setChecked(True)
        self.btn_toggle_ai.clicked.connect(self._toggle_ai_dock)
        toolbar.addWidget(self.btn_toggle_ai)

        self.addToolBarBreak(Qt.ToolBarArea.TopToolBarArea)
        toolbar_pipe = QToolBar("Анализ и сборка")
        toolbar_pipe.setObjectName("toolbar_pipeline")
        toolbar_pipe.setStyleSheet("QToolButton { padding: 3px 6px; font-size: 11px; }")
        self.addToolBar(toolbar_pipe)

        self.act_t_disasm = toolbar_pipe.addAction(tr("btn_disasm_verify"), self.action_disasm_verify)
        self.act_t_static = toolbar_pipe.addAction(tr("btn_static_analyze"), self.action_static_analyze)
        self.act_t_reasm = toolbar_pipe.addAction(tr("btn_reasm_verify"), self.action_reasm_verify)
        self.act_t_ai = toolbar_pipe.addAction(tr("btn_ai_reconstruct"), self.action_ai_reconstruct)
        self.act_t_compile = toolbar_pipe.addAction(tr("btn_compile_cpp"), self.action_compile_cpp)
        self.act_t_verify_io = toolbar_pipe.addAction(tr("btn_verify_io"), self.action_verify_io)
        self._pipeline_actions.extend([
            self.act_t_dump,
            self.act_t_flash,
            self.act_t_disasm,
            self.act_t_static,
            self.act_t_reasm,
            self.act_t_ai,
            self.act_t_compile,
            self.act_t_verify_io,
        ])

        self.dock_terminal.visibilityChanged.connect(self.btn_toggle_terminal.setChecked)
        self.dock_ai.visibilityChanged.connect(self.btn_toggle_ai.setChecked)

        self.lbl_backend_status = QLabel()
        self.lbl_backend_status.setStyleSheet("padding: 0 8px; font-size: 11px;")
        self.lbl_backend_status.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Preferred)
        self.statusBar().addPermanentWidget(self.lbl_backend_status)
        self.statusBar().showMessage(tr("status_ready"))

        self.resizeDocks([self.dock_ai], [320], Qt.Orientation.Horizontal)
        self.resizeDocks([self.dock_terminal], [150], Qt.Orientation.Vertical)
        self._fit_initial_geometry()

    def _fit_initial_geometry(self) -> None:
        """Подбирает стартовый размер окна под доступную область экрана (с учётом DPI-масштаба)."""
        screen = QGuiApplication.primaryScreen()
        min_w = max(900, self.minimumSizeHint().width())
        min_h = max(600, self.minimumSizeHint().height())
        if screen is not None:
            avail = screen.availableGeometry()
            w = max(min(min_w, avail.width()), min(1360, max(920, avail.width() - 40)))
            h = max(min(min_h, avail.height()), min(840, max(620, avail.height() - 60)))
            self.resize(w, h)
        else:
            self.resize(max(min_w, 1280), max(min_h, 780))

    def _update_backend_status_label(self) -> None:
        state = "OK" if self._backend_ready else "нет утилит"
        mode = "RT" if self.backend.supports_assembly else "RO"
        prof = get_mcu_profile(self.current_mcu) or {}
        freq_txt = f" @ {self.current_f_cpu // 1_000_000} MHz" if (prof.get("architecture") == "avr" and self.current_f_cpu >= 1_000_000) else ""
        ai_prov = str(config.get("ai_provider", "offline")).strip().lower() or "offline"
        self.lbl_backend_status.setText(
            f"MCU: {self.current_mcu}{freq_txt} | Backend: {self.backend.backend_id} [{mode}] ({state}) | AI: {ai_prov}"
        )
        if not self._backend_ready and self._backend_missing:
            self.lbl_backend_status.setToolTip("Отсутствуют: " + ", ".join(self._backend_missing))
        else:
            self.lbl_backend_status.setToolTip(self.backend.display_name)

    def _on_mcu_changed(self) -> None:
        new_mcu = str(self.mcu_selector.currentData() or "atmega328p")
        if new_mcu == self.current_mcu:
            return
        self.current_mcu = new_mcu
        prof = get_mcu_profile(new_mcu) or {}
        self.current_board_id = None
        self.current_f_cpu = int(prof.get("f_cpu", 16_000_000))
        self.analysis_db.mcu_type = new_mcu
        self.analysis_db.architecture = str(prof.get("architecture", "unknown"))
        self._select_backend()
        self._update_backend_status_label()
        if self.current_project_dir and self.pm.get_original_firmware_path() is not None:
            self._reload_binary_inspector()

    def _set_mcu_selector(self, mcu_type: str) -> None:
        idx = self.mcu_selector.findData(mcu_type)
        if idx >= 0:
            self.mcu_selector.blockSignals(True)
            self.mcu_selector.setCurrentIndex(idx)
            self.mcu_selector.blockSignals(False)

    def _get_raw_asm(self) -> str:
        if self._overlay_enabled:
            return self._raw_asm_cache
        return self.asm_editor.toPlainText()

    def _render_asm_overlay(self, raw_asm: str) -> str:
        io_map: dict[int, str] | None = None
        mem_map: dict[int, str] | None = None
        if self._asm_substitute:
            tc_bin = self.toolchain.avr_gcc.parent if self.toolchain and self.toolchain.avr_gcc else None
            hw = get_hardware_defs(self.current_mcu, board_id=self.current_board_id, toolchain_bin_dir=tc_bin)
            if hw is not None:
                io_map, mem_map = hw.to_register_maps()
        hidden = ("auto",) if self._asm_hide_auto else ()
        return self.analysis_db.render_annotated_asm(
            raw_asm,
            verbosity=self._asm_verbosity,  # type: ignore[arg-type]
            substitute_operands=self._asm_substitute,
            hidden_layers=hidden,
            io_register_map=io_map,
            mem_register_map=mem_map,
        )

    def _sync_asm_bookmarks(self) -> None:
        bm_addrs = set(self.analysis_db.list_bookmarks())
        if not bm_addrs:
            self.asm_editor.set_bookmarks(set())
            return
        lines: set[int] = set()
        for idx, line in enumerate(self.asm_editor.toPlainText().splitlines(), start=1):
            addr = extract_asm_line_address(line)
            if addr is not None and addr in bm_addrs:
                lines.add(idx)
        self.asm_editor.set_bookmarks(lines)

    def _set_raw_asm(self, text: str) -> None:
        self._raw_asm_cache = text
        self._nav_back.clear()
        self._nav_forward.clear()
        self._update_nav_buttons()
        if self._overlay_enabled:
            self.asm_editor.setReadOnly(True)
            self.asm_editor.setPlainText(self._render_asm_overlay(text))
        else:
            self.asm_editor.setReadOnly(False)
            self.asm_editor.setPlainText(text)
        self._sync_asm_bookmarks()

    def _current_asm_anchor(self) -> tuple[str | None, int]:
        cursor = self.asm_editor.textCursor()
        line_no = cursor.blockNumber() + 1
        line_text = cursor.block().text()
        addr = extract_asm_line_address(line_text)
        return addr, line_no

    def _restore_asm_anchor(self, addr: str | None, fallback_line: int) -> None:
        if addr is not None:
            found = find_asm_symbol_line(self.asm_editor.toPlainText(), addr)
            if found is not None:
                self.asm_editor.goto_line(found)
                return
        self.asm_editor.goto_line(fallback_line)

    def _on_overlay_toggled(self, checked: bool) -> None:
        anchor_addr, anchor_line = self._current_asm_anchor()
        self.cmb_verbosity.setEnabled(checked)
        self.chk_substitute.setEnabled(checked)
        self.chk_hide_auto.setEnabled(checked)
        if checked and not self._overlay_enabled:
            self._raw_asm_cache = self.asm_editor.toPlainText()
            self._overlay_enabled = True
            self.asm_editor.setReadOnly(True)
            self.asm_editor.setPlainText(self._render_asm_overlay(self._raw_asm_cache))
            self._restore_asm_anchor(anchor_addr, anchor_line)
            self._sync_asm_bookmarks()
        elif not checked and self._overlay_enabled:
            self._overlay_enabled = False
            self.asm_editor.setReadOnly(False)
            self.asm_editor.setPlainText(self._raw_asm_cache)
            self._restore_asm_anchor(anchor_addr, anchor_line)
            self._sync_asm_bookmarks()

    def _on_asm_view_options_changed(self) -> None:
        self._asm_verbosity = str(self.cmb_verbosity.currentData() or "compact")
        self._asm_substitute = bool(self.chk_substitute.isChecked())
        self._asm_hide_auto = bool(self.chk_hide_auto.isChecked())
        if self._overlay_enabled:
            anchor_addr, anchor_line = self._current_asm_anchor()
            self.asm_editor.setPlainText(self._render_asm_overlay(self._raw_asm_cache))
            self._restore_asm_anchor(anchor_addr, anchor_line)
            self._sync_asm_bookmarks()

    def _refresh_analysis_views(self) -> None:
        self.ai_dock.set_symbols(self.analysis_db.list_resolved_symbols())
        hist_len = len(self.analysis_db.history_summary(limit=500))
        self.ai_dock.set_history_state(self.analysis_db.can_undo, self.analysis_db.can_redo, hist_len)
        self.act_m_undo.setEnabled(self.analysis_db.can_undo)
        self.act_m_redo.setEnabled(self.analysis_db.can_redo)
        self.ai_dock.set_bugs(self.analysis_db.list_findings())
        self.ai_dock.set_xrefs(self.analysis_db.xrefs, name_resolver=self._resolve_addr_label)
        self.graph_widget.set_data(self.analysis_db, self._raw_asm_cache)
        if self._overlay_enabled:
            anchor_addr, anchor_line = self._current_asm_anchor()
            self.asm_editor.setPlainText(self._render_asm_overlay(self._raw_asm_cache))
            self._restore_asm_anchor(anchor_addr, anchor_line)
        self._sync_asm_bookmarks()

    def _resolve_addr_label(self, addr_hex: str) -> str:
        fn = self.analysis_db.functions.get(addr_hex)
        if fn is not None:
            rn = self.analysis_db.resolve_function_name(addr_hex)
            if isinstance(rn, dict) and rn.get("name"):
                return str(rn["name"])
            return fn.original_name
        sym = self.analysis_db.symbols.get(addr_hex)
        if sym is not None:
            rs = self.analysis_db.resolve_symbol(addr_hex)
            if isinstance(rs, dict) and rs.get("name"):
                return str(rs["name"])
            return sym.original_name
        return ""

    def _persist_analysis_db(self) -> None:
        if self.current_project_dir:
            try:
                self.pm.save_analysis_db(self.analysis_db)
            except Exception:
                pass

    def _reset_agent_session(self) -> None:
        self.agent_history = []
        self.ai_dock.clear_agent_chat()

    def _reload_binary_inspector(self) -> None:
        orig_fw = self.pm.get_original_firmware_path() if self.current_project_dir else None
        if orig_fw is None or not orig_fw.is_file():
            self.binary_inspector = None
        else:
            try:
                self.binary_inspector = BinaryInspector.from_file(orig_fw, mcu_type=self.current_mcu)
            except Exception:
                self.binary_inspector = None
        self.strings_widget.set_inspector(self.binary_inspector)
        self.hex_entropy_widget.set_inspector(self.binary_inspector)

    def _bind_git_tracker(self) -> None:
        if self.current_project_dir and self.current_project_dir.is_dir():
            self.git_tracker = ProjectGitTracker(self.current_project_dir)
        else:
            self.git_tracker = None
        self.git_window.set_tracker(self.git_tracker)

    def _auto_commit(self, message: str) -> None:
        if not config.get("git_auto_commit", True):
            return
        if self.git_tracker is None or not self.git_tracker.is_initialized():
            return
        try:
            self.git_tracker.commit(message)
            self.git_widget.refresh()
        except Exception:
            pass

    def action_open_git_window(self) -> None:
        self.git_window.set_tracker(self.git_tracker)
        self.git_window.show()
        self.git_window.raise_()
        self.git_window.activateWindow()

    def action_open_git_terminal(self) -> None:
        self.git_window.set_tracker(self.git_tracker)
        self.git_window.open_terminal()

    def _jump_to_hex(self, address: int) -> None:
        if self.hex_entropy_widget.goto_address(address):
            self.left_tabs.setCurrentIndex(2)

    def _on_dock_run_agent(self, goal: str, read_only: bool) -> None:
        self.action_run_agent(goal, read_only=read_only, review=self.ai_dock.review_before_apply())

    def action_clear_agent_chat(self) -> None:
        self.agent_history = []
        self.statusBar().showMessage("История диалога AI-агента очищена.")

    def action_save_asm(self) -> None:
        if not self.current_project_dir:
            QMessageBox.warning(self, "Внимание", "Сначала создайте или откройте проект.")
            return
        try:
            self.pm.save_disasm(self._get_raw_asm())
        except Exception as exc:
            QMessageBox.critical(self, "Ошибка сохранения ASM", str(exc))
            return
        self._auto_commit("Save ASM edits")
        self.statusBar().showMessage("ASM сохранён в проект.")

    def action_save_cpp(self) -> None:
        if not self.current_project_dir:
            QMessageBox.warning(self, "Внимание", "Сначала создайте или откройте проект.")
            return
        try:
            self.pm.save_reconstructed_cpp(self.cpp_editor.toPlainText())
        except Exception as exc:
            QMessageBox.critical(self, "Ошибка сохранения C++", str(exc))
            return
        self._auto_commit("Save C++ edits")
        self.statusBar().showMessage("C++ сохранён в проект.")

    def _save_all_editors_for_git(self) -> None:
        if not self.current_project_dir:
            return
        try:
            raw_asm = self._get_raw_asm()
            if raw_asm.strip():
                self.pm.save_disasm(raw_asm)
            cpp_code = self.cpp_editor.toPlainText()
            if cpp_code.strip():
                self.pm.save_reconstructed_cpp(cpp_code)
            self.pm.save_analysis_db(self.analysis_db)
        except Exception:
            pass

    def _on_git_file_restored(self, rel_path: str) -> None:
        if not self.current_project_dir:
            return
        norm = rel_path.replace("\\", "/")
        if norm.endswith("firmware.asm") and self.pm.asm_dir:
            p = self.pm.asm_dir / "firmware.asm"
            if p.is_file():
                self._set_raw_asm(p.read_text(encoding="utf-8", errors="replace"))
        elif norm.endswith("reconstructed.cpp") and self.pm.src_dir:
            p = self.pm.src_dir / "reconstructed.cpp"
            if p.is_file():
                self.cpp_editor.setPlainText(p.read_text(encoding="utf-8", errors="replace"))
        elif norm.endswith("analysis_db.json"):
            prof = get_mcu_profile(self.current_mcu) or {}
            self.analysis_db = self.pm.load_analysis_db(
                default_mcu=self.current_mcu,
                default_arch=str(prof.get("architecture", "unknown")),
            )
            self._refresh_analysis_views()
        self.statusBar().showMessage(f"Файл восстановлен из Git: {rel_path}")

    def retranslate_ui(self) -> None:
        """Обновляет все видимые тексты главного окна и доков без перезапуска."""
        self.setWindowTitle(tr("app_title"))

        self.file_menu.setTitle(tr("menu_file"))
        self.act_m_new.setText(tr("btn_new_project"))
        self.act_m_open_proj.setText(tr("btn_open_project"))
        self.act_m_open_hex.setText(tr("btn_open_hex"))
        self.act_m_dump.setText(tr("btn_dump_mcu"))
        self.act_m_flash.setText(tr("btn_flash_mcu"))
        self.act_m_exit.setText(tr("menu_exit"))

        self.edit_menu.setTitle(tr("menu_edit"))
        self.act_m_undo.setText(tr("btn_undo_analysis"))
        self.act_m_redo.setText(tr("btn_redo_analysis"))
        self.act_m_clear_auto.setText(tr("btn_clear_auto"))

        self.tools_menu.setTitle(tr("menu_tools"))
        self.act_m_disasm.setText(tr("btn_disasm_verify"))
        self.act_m_static.setText(tr("btn_static_analyze"))
        self.act_m_reasm.setText(tr("btn_reasm_verify"))
        self.act_m_ai.setText(tr("btn_ai_reconstruct"))
        self.act_m_compile.setText(tr("btn_compile_cpp"))
        self.act_m_syntax.setText(tr("btn_check_syntax"))
        self.act_m_verify_io.setText(tr("btn_verify_io"))
        self.act_m_import_sym.setText(tr("btn_import_symbols"))
        self.act_m_load_desc.setText(tr("btn_load_device_desc"))
        self.act_m_load_sigs.setText(tr("btn_load_signatures"))
        self.act_m_fw_diff.setText(tr("btn_firmware_diff"))
        self.act_m_rizin_import.setText(tr("btn_rizin_import"))
        self.act_m_git.setText(tr("btn_open_git"))
        self.act_m_git_term.setText(tr("btn_git_terminal"))

        self.act_m_settings.setText(tr("menu_settings"))
        self.act_m_help.setText(tr("menu_help"))

        self.act_t_new.setText(tr("btn_new_project"))
        self.act_t_open_proj.setText(tr("btn_open_project"))
        self.act_t_open_hex.setText(tr("btn_open_hex"))
        self.act_t_dump.setText(tr("btn_dump_mcu"))
        self.act_t_flash.setText(tr("btn_flash_mcu"))
        self.act_t_disasm.setText(tr("btn_disasm_verify"))
        self.act_t_static.setText(tr("btn_static_analyze"))
        self.act_t_reasm.setText(tr("btn_reasm_verify"))
        self.act_t_ai.setText(tr("btn_ai_reconstruct"))
        self.act_t_compile.setText(tr("btn_compile_cpp"))
        self.act_t_verify_io.setText(tr("btn_verify_io"))
        self.act_t_git.setText(tr("btn_open_git"))
        self.act_t_settings.setText(tr("btn_settings"))

        self.lbl_tab_asm.setText(tr("tab_asm"))
        self.btn_save_asm.setText(tr("btn_save_asm"))
        self.btn_asm_export.setText(tr("btn_export_renamed_asm"))
        self.chk_overlay.setText(tr("btn_overlay_annotations"))
        self.chk_substitute.setText(tr("chk_substitute_operands"))
        self.chk_hide_auto.setText(tr("chk_hide_auto"))
        self.cmb_verbosity.setItemText(0, tr("verbosity_compact"))
        self.cmb_verbosity.setItemText(1, tr("verbosity_verbose"))
        self.lbl_tab_cpp.setText(tr("tab_cpp"))
        self.btn_cpp_syntax.setText(tr("btn_check_syntax"))
        self.btn_cpp_skeleton.setText(tr("btn_c_skeleton"))
        self.btn_save_cpp.setText(tr("btn_save_cpp"))
        self.left_tabs.setTabText(0, tr("tab_asm"))
        self.left_tabs.setTabText(1, tr("tab_strings"))
        self.left_tabs.setTabText(2, tr("tab_hex_entropy"))
        self.left_tabs.setTabText(3, tr("tab_graph"))
        self.dock_ai.setWindowTitle(tr("dock_ai"))
        self.btn_toggle_terminal.setToolTip(tr("dock_terminal"))
        self.btn_toggle_ai.setToolTip(tr("dock_ai"))

        self.ai_dock.retranslate_ui()
        self.dock_terminal.retranslate_ui()
        self.statusBar().showMessage(tr("status_ready"))

    def _set_pipeline_enabled(self, enabled: bool) -> None:
        for act in self._pipeline_actions:
            act.setEnabled(enabled)
        self.mcu_selector.setEnabled(enabled)
        self.ai_dock.set_agent_busy(not enabled)

    def _start_worker(self, action_name: str, progress_msg: str, **kwargs) -> bool:
        if self.worker is not None and self.worker.isRunning():
            QMessageBox.warning(
                self,
                "Операция выполняется",
                "Дождитесь завершения текущей фоновой задачи.",
            )
            return False

        self._set_pipeline_enabled(False)
        worker = PipelineWorker(action_name, progress_msg=progress_msg, **kwargs)
        worker.setParent(self)
        worker.progress.connect(self.statusBar().showMessage)
        worker.result_ready.connect(self._on_worker_finished)
        worker.error.connect(self._on_worker_error)
        worker.finished.connect(self._cleanup_worker)
        self.worker = worker
        worker.start()
        return True

    def _cleanup_worker(self) -> None:
        if self.worker is not None:
            self.worker.deleteLater()
            self.worker = None
        self._set_pipeline_enabled(True)
        if self._pending_disasm_after_dump:
            self._pending_disasm_after_dump = False
            self.action_disasm_verify()

    def apply_theme(self):
        theme_name = normalize_theme_name(str(config.get("theme", "dark")))
        self.setStyleSheet(get_theme_stylesheet(theme_name))
        self.asm_editor.apply_theme(theme_name)
        self.cpp_editor.apply_theme(theme_name)
        self.asm_highlighter.set_theme(theme_name)
        self.cpp_highlighter.set_theme(theme_name)
        self.ai_dock.apply_theme(theme_name)
        self.dock_terminal.apply_theme(theme_name)
        self.graph_widget.apply_theme(theme_name)

    def open_settings(self):
        prev_lang = config.get("language")
        prev_tc = (
            config.get("custom_toolchain_dir"),
            config.get("custom_avrdude_path"),
            config.get("custom_simavr_path"),
            config.get("custom_arm_toolchain_dir"),
            config.get("custom_rizin_path"),
            config.get("custom_ghidra_dir"),
            config.get("preferred_backend"),
        )
        dlg = SettingsDialog(self)
        if dlg.exec():
            self.apply_theme()
            new_tc = (
                config.get("custom_toolchain_dir"),
                config.get("custom_avrdude_path"),
                config.get("custom_simavr_path"),
                config.get("custom_arm_toolchain_dir"),
                config.get("custom_rizin_path"),
                config.get("custom_ghidra_dir"),
                config.get("preferred_backend"),
            )
            if new_tc != prev_tc:
                self.toolchain = self._discover_toolchain(force_refresh=True)
                self._init_services()
            else:
                self.orchestrator = self._build_orchestrator()

            if not self.current_project_dir:
                def_mcu = str(config.get("default_mcu", "atmega328p"))
                if def_mcu in MCU_PROFILES:
                    self.current_mcu = def_mcu
                    self.current_board_id = None
                    prof = get_mcu_profile(def_mcu) or {}
                    self.current_f_cpu = int(prof.get("f_cpu", 16_000_000))
                    self._set_mcu_selector(def_mcu)
                    self._select_backend()

            self._update_backend_status_label()
            self.ai_dock.agent_review_chk.setChecked(bool(config.get("agent_review_before_apply", True)))
            self.ai_dock.update_ai_mode_banner()
            self.dock_terminal.set_default_baudrate(int(config.get("default_baudrate", 115200)))

            new_verb = str(config.get("analysis_verbosity", "compact"))
            if new_verb in ("compact", "verbose"):
                v_idx = self.cmb_verbosity.findData(new_verb)
                if v_idx >= 0:
                    self.cmb_verbosity.setCurrentIndex(v_idx)
            self.chk_substitute.setChecked(bool(config.get("analysis_substitute_operands", False)))

            if config.get("language") != prev_lang:
                self.retranslate_ui()

            QMessageBox.information(self, "OK", "Настройки применены!")

    def open_help(self):
        dlg = HelpDialog(self)
        dlg.exec()

    def action_new_project(self):
        name, ok = QInputDialog.getText(self, tr("btn_new_project"), "Имя проекта:")
        if not ok or not name.strip():
            return
        try:
            mcu = self.current_mcu or str(config.get("default_mcu", "atmega328p"))
            self.current_project_dir = self.pm.create_project(
                name, mcu, board_id=self.current_board_id, f_cpu=self.current_f_cpu
            )
            self.current_mcu = mcu
        except (ValueError, FileExistsError, OSError) as exc:
            QMessageBox.warning(self, "Не удалось создать проект", str(exc))
            return

        prof = get_mcu_profile(self.current_mcu) or {}
        self.analysis_db = AnalysisDB(
            mcu_type=self.current_mcu,
            architecture=str(prof.get("architecture", "unknown")),
        )
        self.disasm_meta = None
        self._set_raw_asm("")
        self.cpp_editor.clear()
        self.ai_dock.set_bugs([])
        self.ai_dock.set_notes("")
        self._reset_agent_session()
        self._reload_binary_inspector()
        self._bind_git_tracker()
        self._refresh_analysis_views()
        self._select_backend()
        self._update_backend_status_label()
        self.statusBar().showMessage(f"Проект '{name.strip()}' создан ({self.current_mcu}).")
        QMessageBox.information(self, "Готово", f"{tr('msg_proj_created')}\n{self.current_project_dir}")

    def action_open_project(self):
        selected = QFileDialog.getExistingDirectory(
            self, tr("btn_open_project"), str(self.pm.workspace_dir)
        )
        if not selected:
            return
        try:
            meta = self.pm.open_project(selected)
        except (FileNotFoundError, ValueError, OSError) as exc:
            QMessageBox.warning(self, "Не удалось открыть проект", str(exc))
            return

        self.current_project_dir = self.pm.current_project_dir
        proj_mcu = str(meta.get("target_mcu", self.current_mcu))
        if proj_mcu in MCU_PROFILES:
            self.current_mcu = proj_mcu
            self._set_mcu_selector(proj_mcu)
        prof = get_mcu_profile(self.current_mcu) or {}
        self.current_board_id = meta.get("board_id")
        saved_fcpu = meta.get("f_cpu")
        self.current_f_cpu = int(saved_fcpu) if saved_fcpu else int(prof.get("f_cpu", 16_000_000))
        self.analysis_db = self.pm.load_analysis_db(
            default_mcu=self.current_mcu,
            default_arch=str(prof.get("architecture", "unknown")),
        )
        self._select_backend()
        self._update_backend_status_label()

        self.disasm_meta = None
        asm_loaded = ""
        if self.pm.asm_dir:
            asm_file = self.pm.asm_dir / "firmware.asm"
            if asm_file.is_file():
                asm_loaded = asm_file.read_text(encoding="utf-8", errors="replace")
        self._set_raw_asm(asm_loaded)

        self.cpp_editor.clear()
        if self.pm.src_dir:
            cpp_file = self.pm.src_dir / "reconstructed.cpp"
            if cpp_file.is_file():
                self.cpp_editor.setPlainText(cpp_file.read_text(encoding="utf-8", errors="replace"))

        self._reset_agent_session()
        self._reload_binary_inspector()
        self._bind_git_tracker()
        self._refresh_analysis_views()
        self.statusBar().showMessage(f"Открыт проект '{meta.get('project_name', Path(selected).name)}'.")

    def action_open_hex(self):
        if not self.current_project_dir:
            self.action_new_project()
            if not self.current_project_dir:
                return

        file_path, _ = QFileDialog.getOpenFileName(
            self,
            tr("btn_open_hex"),
            "",
            "Intel HEX (*.hex *.ihex *.ihx);;Binary (*.bin);;All (*.*)",
        )
        if not file_path:
            return
        try:
            saved_path, sha256 = self.pm.save_original_firmware(Path(file_path))
        except (FileExistsError, FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
            QMessageBox.warning(self, "Ошибка импорта прошивки", str(exc))
            return

        self.analysis_db.firmware_sha256 = sha256
        self._persist_analysis_db()
        self.disasm_meta = None
        self._reload_binary_inspector()
        self.statusBar().showMessage(f"Файл заблокирован: {saved_path.name}")
        QMessageBox.information(self, "Backup OK", f"{tr('msg_backup_ok')}\n{sha256}")

    def action_dump_mcu(self):
        if not self.current_project_dir:
            self.action_new_project()
            if not self.current_project_dir:
                return

        prof = get_mcu_profile(self.current_mcu) or {}
        if prof.get("architecture") != "avr":
            QMessageBox.information(
                self,
                "Только для AVR",
                f"Чтение через avrdude поддерживается только для AVR (сейчас выбран {self.current_mcu}). "
                "Для ARM / RISC-V / ЭБУ импортируйте .HEX или .BIN через «Открыть .HEX / .BIN».",
            )
            return

        if self.pm.get_original_firmware_path() is not None:
            QMessageBox.warning(
                self,
                "Внимание",
                "В этом проекте уже сохранён защищённый оригинал прошивки. "
                "Создайте новый проект для чтения новой платы.",
            )
            return

        if self.dock_terminal.serial_client.is_connected:
            QMessageBox.warning(
                self,
                "Порт занят",
                "Отключите Serial-терминал перед запуском avrdude, чтобы освободить COM-порт.",
            )
            return

        dlg = DumpMcuDialog(
            self,
            default_mcu=self.current_mcu,
            avrdude_found=self.toolchain.avrdude is not None,
            default_board=self.current_board_id,
        )
        if not dlg.exec():
            return

        params = dlg.get_params()
        fd, raw_tmp = tempfile.mkstemp(prefix="mcu_dump_", suffix=".hex")
        os.close(fd)
        Path(raw_tmp).unlink(missing_ok=True)

        raw_tmp_eeprom = ""
        if params.get("dump_eeprom"):
            fd_e, raw_tmp_eeprom = tempfile.mkstemp(prefix="mcu_eeprom_", suffix=".hex")
            os.close(fd_e)
            Path(raw_tmp_eeprom).unlink(missing_ok=True)

        self._start_worker(
            "dump_mcu",
            tr("status_dump_progress"),
            hardware=self.hardware,
            temp_output=raw_tmp,
            temp_eeprom=raw_tmp_eeprom,
            **params,
        )

    def action_flash_mcu(self):
        prof = get_mcu_profile(self.current_mcu) or {}
        if prof.get("architecture") != "avr":
            QMessageBox.information(
                self,
                "Только для AVR",
                f"Прошивка через avrdude поддерживается только для AVR (сейчас выбран {self.current_mcu}).",
            )
            return

        if self.dock_terminal.serial_client.is_connected:
            QMessageBox.warning(
                self,
                "Порт занят",
                "Отключите Serial-терминал перед прошивкой, чтобы освободить COM-порт.",
            )
            return

        candidates: list[tuple[str, Path]] = []
        if self.current_project_dir:
            rec_hex = self.current_project_dir / "reconstructed_src" / "reconstructed.hex"
            if rec_hex.is_file():
                candidates.append(("Скомпилированный C++", rec_hex))
            for ext in (".hex", ".ihex", ".ihx", ".bin"):
                reasm = self.current_project_dir / "disasm" / f"reasm{ext}"
                if reasm.is_file():
                    candidates.append(("Пересобранный ASM", reasm))
                    break
            orig = self.pm.get_original_firmware_path()
            if orig is not None and orig.is_file():
                candidates.append(("Оригинал из backup (откат)", orig))

        dlg = FlashMcuDialog(
            self,
            default_mcu=self.current_mcu,
            default_board=self.current_board_id,
            avrdude_found=self.toolchain.avrdude is not None,
            candidates=candidates,
        )
        if not dlg.exec():
            return

        params = dlg.get_params()
        self._start_worker(
            "flash_mcu",
            tr("status_flash_progress"),
            hardware=self.hardware,
            **params,
        )

    def action_disasm_verify(self):
        if not self.current_project_dir:
            QMessageBox.warning(self, "Внимание", "Сначала создайте проект и откройте HEX/BIN файл.")
            return

        orig_fw = self.pm.get_original_firmware_path()
        if orig_fw is None:
            QMessageBox.warning(self, "Внимание", "В проекте не найден оригинал прошивки.")
            return

        self._select_backend()
        self._update_backend_status_label()

        asm_out = self.current_project_dir / "disasm" / "firmware.asm"
        reasm_ext = orig_fw.suffix.lower() if orig_fw.suffix.lower() in (".hex", ".ihex", ".ihx", ".bin") else ".bin"
        reasm_out = self.current_project_dir / "disasm" / f"reasm{reasm_ext}"

        self._start_worker(
            "disasm_verify",
            tr("status_disasm_progress"),
            backend=self.backend,
            orig_hex=orig_fw,
            asm_out=asm_out,
            reasm_hex=reasm_out,
            mcu_type=self.current_mcu,
        )

    def action_reasm_verify(self):
        if not self.current_project_dir:
            QMessageBox.warning(self, "Внимание", "Сначала создайте или откройте проект.")
            return
        if not self.backend.supports_assembly:
            QMessageBox.information(
                self,
                "Только чтение",
                f"Бэкенд '{self.backend.display_name}' не поддерживает обратную сборку.",
            )
            return
        orig_fw = self.pm.get_original_firmware_path()
        if orig_fw is None:
            QMessageBox.warning(self, "Внимание", "В проекте не найден оригинал прошивки.")
            return
        asm_text = self._get_raw_asm()
        if not asm_text.strip():
            QMessageBox.warning(self, "Внимание", "Редактор ASM пуст.")
            return

        try:
            asm_file = self.pm.save_disasm(asm_text)
        except Exception as exc:
            QMessageBox.critical(self, "Ошибка сохранения", str(exc))
            return

        reasm_ext = orig_fw.suffix.lower() if orig_fw.suffix.lower() in (".hex", ".ihex", ".ihx", ".bin") else ".bin"
        reasm_out = self.current_project_dir / "disasm" / f"reasm{reasm_ext}"
        segments = self.disasm_meta.get("segments") if isinstance(self.disasm_meta, dict) else None

        self._start_worker(
            "reasm_verify",
            tr("status_reasm_progress"),
            backend=self.backend,
            orig_hex=orig_fw,
            asm_file=asm_file,
            reasm_hex=reasm_out,
            mcu_type=self.current_mcu,
            segments=segments,
        )

    def action_ai_reconstruct(self):
        if str(config.get("ai_provider", "offline")).strip().lower() == "offline":
            QMessageBox.information(
                self,
                "Режим OFFLINE",
                "Сейчас включён режим без AI (offline).\n\n"
                "Для работы без сети используйте кнопку «Автоанализ (без AI)» и кнопку «C-скелет».\n"
                "Чтобы включить AI-реконструкцию, выберите Ollama или API-провайдера в Настройках → Анализ и AI.",
            )
            return
        if not self.disasm_meta:
            raw = self._get_raw_asm()
            if not raw.strip():
                QMessageBox.warning(self, "Внимание", "Сначала выполните дизассемблирование.")
                return
            self.disasm_meta = {
                "asm_text": raw,
                "functions": [
                    {
                        "name": fn.original_name,
                        "address": fn.address,
                        "address_hex": fn.address_hex,
                        "callers": list(fn.callers),
                        "callees": list(fn.callees),
                    }
                    for fn in self.analysis_db.functions.values()
                ],
                "entry_points": [
                    {"name": fn.original_name, "address": fn.address, "address_hex": fn.address_hex}
                    for fn in self.analysis_db.functions.values()
                    if fn.is_entry
                ],
            }

        self._start_worker(
            "ai_reconstruct",
            tr("status_ai_progress"),
            orchestrator=self.orchestrator,
            disasm_meta=self.disasm_meta,
            mcu_type=self.current_mcu,
        )

    def action_run_agent(self, goal: str, read_only: bool = False, review: bool = False):
        agent = self._build_firmware_agent()
        if str(getattr(agent.orchestrator, "provider", "offline")).strip().lower() == "offline":
            self.ai_dock.append_agent_log(
                "ℹ AI отключён (режим offline). Запустите «Автоанализ (без AI)» или включите Ollama/API в Настройках."
            )
            self.statusBar().showMessage("AI-агент отключён в режиме offline.")
            return
        raw_asm = self._get_raw_asm()
        if not raw_asm.strip() and not self.analysis_db.functions and self.binary_inspector is None:
            QMessageBox.warning(self, "Внимание", "Сначала дизассемблируйте прошивку или откройте проект с ASM.")
            return

        # Передаём в фоновый поток изолированную копию AnalysisDB (исключаем гонки данных)
        working_db = AnalysisDB.from_dict(self.analysis_db.to_dict())
        mode_tag = "RO" if read_only else ("RW+review" if review else "RW[ai]")
        self.ai_dock.append_agent_log(f"\n>>> [{mode_tag}] {goal}")

        started = self._start_worker(
            "agent_run",
            tr("status_agent_progress"),
            agent=agent,
            working_db=working_db,
            goal=goal,
            raw_asm=raw_asm,
            cpp_code=self.cpp_editor.toPlainText(),
            mcu_type=self.current_mcu,
            read_only=read_only,
            inspector=self.binary_inspector,
            conversation_history=list(self.agent_history),
            review=bool(review),
        )
        if started:
            self.ai_dock.agent_input.clear()

    def action_stop_agent(self):
        if self.worker is not None and self.worker.isRunning():
            self.worker.request_cancel()
            self.statusBar().showMessage("Остановка внутреннего AI-агента...")

    def action_undo_analysis(self):
        if self.worker is not None and self.worker.isRunning():
            return
        undone = self.analysis_db.undo()
        if undone:
            self._persist_analysis_db()
            self._refresh_analysis_views()
            self.statusBar().showMessage(f"Отменено: {undone['label']} ({undone['ops_count']} изм.)")

    def action_redo_analysis(self):
        if self.worker is not None and self.worker.isRunning():
            return
        redone = self.analysis_db.redo()
        if redone:
            self._persist_analysis_db()
            self._refresh_analysis_views()
            self.statusBar().showMessage(f"Повторено: {redone['label']} ({redone['ops_count']} изм.)")

    def action_promote_symbol(self, symbol_key: str):
        if self.worker is not None and self.worker.isRunning():
            return
        try:
            self.analysis_db.promote_symbol(symbol_key, from_layer=None, to_layer="user")
        except KeyError as exc:
            QMessageBox.information(self, "Подтверждение", str(exc))
            return
        self._persist_analysis_db()
        self._refresh_analysis_views()
        self.statusBar().showMessage(f"Символ {symbol_key} подтверждён в слой user.")

    # --- Статический автоанализ (без AI, всегда запускается по кнопке) ---

    def action_analyze_reachability(self) -> None:
        """Show conservative reachable ASM regions from reset and named ISR roots."""
        raw_asm = self._get_raw_asm()
        if not raw_asm.strip():
            QMessageBox.information(self, "Область достижимости", "Сначала загрузите или дизассемблируйте прошивку.")
            return
        profile = get_mcu_profile(self.current_mcu) or {}
        if str(profile.get("architecture", "")).lower() != "avr":
            QMessageBox.information(
                self,
                "Область достижимости",
                "Этот проход пока поддерживает только AVR ASM.",
            )
            return

        def resolved_name(address: str, fn) -> str:
            resolved = self.analysis_db.resolve_function_name(address)
            return str(resolved.get("name") or fn.original_name)

        reset_candidates = []
        interrupt_roots = []
        for address, fn in self.analysis_db.functions.items():
            name = resolved_name(address, fn)
            normalized = name.lower()
            try:
                addr = int(address, 16)
            except (TypeError, ValueError):
                continue
            if normalized in {"reset_handler", "__init", "main", "setup"}:
                priority = {"reset_handler": 0, "__init": 1, "main": 2, "setup": 3}[normalized]
                reset_candidates.append((priority, addr, name))
            if name.startswith(("ISR_", "__vector_")):
                interrupt_roots.append((addr, name))

        if not reset_candidates:
            QMessageBox.warning(
                self,
                "Область достижимости",
                "В базе анализа не найден корень reset_handler, __init, main или setup. "
                "Сначала запустите автоанализ либо задайте точку входа в символах.",
            )
            return

        _priority, reset_addr, reset_name = min(reset_candidates)
        roots = [(reset_addr, reset_name)] + sorted(set(interrupt_roots))
        lines = [
            "Консервативный отчёт по ASM. Это область возможного выполнения, не доказательство эквивалентности.",
            "Условные ветви без доказанного значения проходят по обоим направлениям.",
            "ISR показаны как отдельные корни; это не доказывает, что прерывание включено на reset-пути.",
            "",
        ]
        for root_addr, root_name in roots:
            report = analyze_asm_reachability(
                raw_asm,
                [root_addr],
                mcu_type=self.current_mcu,
                f_cpu=self.current_f_cpu,
            )
            lines.append(f"{root_name} @ 0x{root_addr:04X}: {len(report.reachable_addresses)} инструкций")
            if report.natural_loops:
                lines.append("  Циклы-кандидаты по доминаторам (кандидаты на будущую структуризацию):")
                lines.extend(
                    f"    header {loop['header']}, latch {loop['latch']}: "
                    f"{len(loop['body_blocks'])} блоков; {', '.join(loop['backedge_kinds'])}"
                    for loop in report.natural_loops
                )
            if report.control_flow_edges:
                edge_counts: Dict[str, int] = {}
                for _source, _target, edge_kind in report.control_flow_edges:
                    edge_counts[edge_kind] = edge_counts.get(edge_kind, 0) + 1
                lines.append(
                    "  CFG-переходы: " + ", ".join(
                        f"{kind}×{count}" for kind, count in sorted(edge_counts.items())
                    )
                )
            if report.mnemonic_counts:
                profile_text = ", ".join(
                    f"{mnemonic}×{count}"
                    for mnemonic, count in sorted(
                        report.mnemonic_counts.items(), key=lambda pair: (-pair[1], pair[0])
                    )
                )
                lines.append(f"  Инвентаризация мнемоник: {profile_text}")
            if report.translation_requirement_counts:
                lines.append("  Предварительная карта семантики для будущего ASM→C++ (перевод не выполнялся; семейства могут пересекаться):")
                for family, members in sorted(report.translation_requirement_counts.items()):
                    summary = ", ".join(f"{name}×{count}" for name, count in sorted(members.items()))
                    lines.append(f"    {family}: {summary}")
            if report.peripheral_access_counts:
                lines.append("  Прямые обращения к регистрам периферии:")
                lines.extend(
                    f"    {name}: {count}"
                    for name, count in sorted(report.peripheral_access_counts.items())
                )
            if report.sram_access_counts:
                sram_text = ", ".join(
                    f"0x{addr:04X}×{count}"
                    for addr, count in sorted(report.sram_access_counts.items())
                )
                lines.append(f"  Прямые обращения к SRAM: {sram_text}")
            if report.sram_access_map:
                lines.append("  Карта SRAM (R/W; включает разрешённые указатели и выведенные диапазоны):")
                lines.extend(
                    f"    0x{addr:04X}: R={access.get('read', 0)}, W={access.get('write', 0)}"
                    for addr, access in sorted(report.sram_access_map.items())
                )
            if report.indirect_memory_accesses:
                lines.append(
                    f"  Непрямые обращения через указатели: {report.indirect_memory_accesses}; "
                    f"разрешено {report.indirect_memory_accesses - report.unresolved_indirect_memory_accesses}, "
                    f"не разрешено {report.unresolved_indirect_memory_accesses}"
                )
            if report.resolved_indirect_access_counts:
                lines.append("  Разрешённые обращения через указатели:")
                lines.extend(
                    f"    {name}: {count}"
                    for name, count in sorted(report.resolved_indirect_access_counts.items())
                )
            if report.inferred_pointer_ranges:
                lines.append("  Диапазоны адресов, выведенные из простого цикла указателя:")
                lines.extend(
                    f"    0x{address:04X}: {description}"
                    for address, description in sorted(report.inferred_pointer_ranges.items())
                )
            if report.unresolved_indirect_access_details:
                lines.append("  Неразрешённые косвенные обращения (инструкция и причина):")
                lines.extend(
                    f"    0x{address:04X}: {detail}"
                    for address, detail in sorted(report.unresolved_indirect_access_details.items())
                )
            if report.truncated:
                lines.append("  ВНИМАНИЕ: анализ остановлен по лимиту; результат неполный.")
            entries = sorted(report.function_names.items())
            if entries:
                lines.append("  Точки входа функций/блоков:")
                lines.extend(f"    0x{addr:04X}  {name}" for addr, name in entries)
            if report.resolved_branches:
                lines.append("  Условия, разрешённые анализом констант:")
                lines.extend(
                    f"    0x{addr:04X}: {proof}"
                    for addr, proof in sorted(report.resolved_branches.items())
                )
            if report.nonreturning_calls:
                lines.append("  Вызовы без достижимого возврата:")
                lines.extend(
                    f"    0x{addr:04X} -> 0x{target:04X}"
                    for addr, target in sorted(report.nonreturning_calls.items())
                )
            if report.unresolved_transfers:
                unresolved = ", ".join(
                    f"0x{addr:04X} ({mnemonic})"
                    for addr, mnemonic in sorted(report.unresolved_transfers.items())
                )
                lines.append(f"  Неразрешённые переходы: {unresolved}")
            lines.append("")

        QMessageBox.information(self, "Область достижимости ASM", "\n".join(lines))
        self.statusBar().showMessage("Область достижимости ASM рассчитана; переходы по векторам анализируются отдельно.")

    def action_static_analyze(self) -> None:
        raw_asm = self._get_raw_asm()
        if not raw_asm.strip():
            QMessageBox.warning(self, "Внимание", "Сначала дизассемблируйте прошивку или откройте проект с ASM.")
            return
        working_db = AnalysisDB.from_dict(self.analysis_db.to_dict())
        tc_bin = self.toolchain.avr_gcc.parent if self.toolchain and self.toolchain.avr_gcc else None
        self._start_worker(
            "static_analyze",
            tr("status_static_progress"),
            working_db=working_db,
            raw_asm=raw_asm,
            mcu_type=self.current_mcu,
            board_id=self.current_board_id,
            f_cpu=self.current_f_cpu,
            toolchain_bin_dir=tc_bin,
            inspector=self.binary_inspector,
            device_desc=self._device_desc,
            signature_db=self._signature_db,
        )

    def action_clear_auto_layer(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        removed = self.analysis_db.clear_layer("auto")
        if removed == 0:
            self.statusBar().showMessage("В слое [AUTO] нет записей для очистки.")
            return
        self._persist_analysis_db()
        self._refresh_analysis_views()
        self.statusBar().showMessage(f"Слой [AUTO] очищен (удалено записей: {removed}). Можно отменить через Undo.")

    def action_import_symbols(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Импорт символов (.elf / .map / .sym)",
            "",
            "Symbols (*.elf *.axf *.out *.map *.sym *.syms *.nm);;All (*.*)",
        )
        if not path:
            return
        try:
            fmt, syms = import_symbols_file(path, mcu_type=self.current_mcu)
            rep = apply_imported_symbols(self.analysis_db, syms, source_name=Path(path).name, fmt=fmt)
        except Exception as exc:
            QMessageBox.critical(self, "Ошибка импорта символов", str(exc))
            return
        self._persist_analysis_db()
        self._refresh_analysis_views()
        self._auto_commit(f"Import symbols ({fmt}) [imported]")
        self.statusBar().showMessage(
            f"Импортировано ({fmt.upper()}): ф-ций={rep.functions_applied}, "
            f"переменных={rep.variables_applied}, меток={rep.labels_applied}."
        )
        QMessageBox.information(self, "Импорт символов", rep.format_summary())

    def action_load_device_desc(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Загрузить описание МК (ATDF / SVD)",
            "",
            "Device Descriptions (*.atdf *.svd *.xml);;All (*.*)",
        )
        if not path:
            return
        try:
            desc = load_device_description(path)
        except Exception as exc:
            QMessageBox.critical(self, "Ошибка загрузки ATDF/SVD", str(exc))
            return
        self._device_desc = desc
        summary = desc.format_summary()
        self.statusBar().showMessage(f"{summary} (будет использовано при Автоанализе)")
        QMessageBox.information(
            self,
            "Описание МК загружено",
            f"{summary}\n\nЗапустите «Автоанализ (без AI)», чтобы применить регистры к листингу.",
        )

    def action_load_signatures(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Загрузить пользовательские сигнатуры (.json)",
            "",
            "JSON Signatures (*.json);;All (*.*)",
        )
        if not path:
            return
        try:
            sdb = SignatureDatabase.from_json_file(path, include_builtin=True)
        except Exception as exc:
            QMessageBox.critical(self, "Ошибка загрузки сигнатур", str(exc))
            return
        self._signature_db = sdb
        msg = f"Загружено сигнатур (включая встроенные): {len(sdb.rules)} ({Path(path).name})."
        self.statusBar().showMessage(msg)
        QMessageBox.information(self, "Сигнатуры загружены", msg)

    def action_firmware_diff(self) -> None:
        from core.analysis.avr_hardware_defs import AVR_SRAM_BOUNDS

        orig_fw = self.pm.get_original_firmware_path() if self.current_project_dir else None
        raw_asm = self._get_raw_asm()
        sram_start = AVR_SRAM_BOUNDS.get((self.current_mcu or "").lower(), (0x0100, 0))[0]
        dlg = FirmwareDiffDialog(
            target_bin_path=orig_fw,
            target_asm=raw_asm,
            target_db=self.analysis_db,
            sram_start=sram_start,
            parent=self,
        )
        dlg.address_selected.connect(self._jump_to_asm_target)

        def _on_apply(fn_report: FunctionDiffReport) -> None:
            counts = apply_subtraction_to_db(self.analysis_db, fn_report, propagate_names=True)
            self._persist_analysis_db()
            self._refresh_analysis_views()
            self._auto_commit(f"Firmware diff subtraction ({fn_report.base_label}) [auto]")
            QMessageBox.information(
                dlg,
                "Теги применены [auto]",
                f"Совпало с базой: {counts['base_exact']} (переименовано: {counts['renamed']})\n"
                f"Изменено: {counts['modified']}\n"
                f"Уникальный пользовательский код: {counts['user_code']}\n\n"
                "Изменения записаны в слой [auto] и отменяются через Undo.",
            )

        dlg.apply_requested.connect(_on_apply)
        try:
            dlg.exec()
        finally:
            dlg.deleteLater()

    # --- Интерактивные инструменты ASM и C++ ---

    def _open_active_find(self, replace: bool = False) -> None:
        fw = self.focusWidget()
        if fw is self.cpp_editor or (fw is not None and self.cpp_find_bar.isAncestorOf(fw)):
            self.cpp_find_bar.open_bar(replace=replace)
        elif replace and self.asm_editor.isReadOnly():
            self.cpp_find_bar.open_bar(replace=True)
        else:
            self.left_tabs.setCurrentIndex(0)
            self.asm_find_bar.open_bar(replace=False)

    def _open_active_goto(self) -> None:
        fw = self.focusWidget()
        is_cpp = fw is self.cpp_editor
        self._open_goto_dialog(is_cpp=is_cpp)

    def _open_goto_dialog(self, is_cpp: bool = False) -> None:
        prompt = "Номер строки или имя функции:" if is_cpp else "Номер строки, адрес (0x004A) или имя метки/функции:"
        text, ok = QInputDialog.getText(self, "Перейти к...", prompt)
        if not ok or not text.strip():
            return
        target = text.strip()
        if target.isdigit():
            editor = self.cpp_editor if is_cpp else self.asm_editor
            if not is_cpp:
                self._push_asm_nav(self.asm_editor.textCursor().blockNumber() + 1)
                self.left_tabs.setCurrentIndex(0)
            editor.goto_line(int(target))
            return
        if is_cpp:
            self._goto_cpp_symbol(target)
        else:
            self._jump_to_asm_target(target)

    def _push_asm_nav(self, line_no: int) -> None:
        if line_no <= 0:
            return
        if not self._nav_back or self._nav_back[-1] != line_no:
            self._nav_back.append(line_no)
            if len(self._nav_back) > 100:
                self._nav_back = self._nav_back[-100:]
        self._nav_forward.clear()
        self._update_nav_buttons()

    def _update_nav_buttons(self) -> None:
        if hasattr(self, "btn_nav_back"):
            self.btn_nav_back.setEnabled(bool(self._nav_back))
            self.btn_nav_fwd.setEnabled(bool(self._nav_forward))

    def _nav_asm_back(self) -> None:
        if not self._nav_back:
            return
        cur = self.asm_editor.textCursor().blockNumber() + 1
        target = self._nav_back.pop()
        self._nav_forward.append(cur)
        self._update_nav_buttons()
        self.left_tabs.setCurrentIndex(0)
        self.asm_editor.goto_line(target)

    def _nav_asm_forward(self) -> None:
        if not self._nav_forward:
            return
        cur = self.asm_editor.textCursor().blockNumber() + 1
        target = self._nav_forward.pop()
        self._nav_back.append(cur)
        self._update_nav_buttons()
        self.left_tabs.setCurrentIndex(0)
        self.asm_editor.goto_line(target)

    def _jump_to_asm_target(self, token: str, *, record_history: bool = True) -> None:
        tok = str(token or "").strip().rstrip(":,;")
        if not tok:
            return
        resolved_token = tok
        for fn in self.analysis_db.functions.values():
            rinfo = self.analysis_db.resolve_function_name(fn.address_hex)
            if tok in (rinfo.get("name"), fn.original_name, fn.address_hex, f"func:{fn.address_hex}"):
                resolved_token = fn.address_hex or fn.original_name
                break
        else:
            sym = self.analysis_db.symbols.get(tok)
            if sym is not None:
                resolved_token = sym.address_hex or sym.original_name
            else:
                for sk, sv in self.analysis_db.symbols.items():
                    rs = self.analysis_db.resolve_symbol(sk)
                    if rs and tok in (rs.get("name"), sv.original_name):
                        resolved_token = sv.address_hex or sv.original_name
                        break
        line_no = find_asm_symbol_line(self.asm_editor.toPlainText(), resolved_token)
        if line_no is None and resolved_token != tok:
            line_no = find_asm_symbol_line(self.asm_editor.toPlainText(), tok)
        if line_no is None:
            self.statusBar().showMessage(f"Символ или адрес не найден в ASM: {tok}")
            return
        if record_history:
            cur = self.asm_editor.textCursor().blockNumber() + 1
            if cur != line_no:
                self._push_asm_nav(cur)
        self.left_tabs.setCurrentIndex(0)
        self.asm_editor.goto_line(line_no)
        self.statusBar().showMessage(f"Переход: {tok} → строка {line_no}")

    def _on_asm_bookmark_toggled(self, line_no: int) -> None:
        block = self.asm_editor.document().findBlockByNumber(max(0, line_no - 1))
        if not block.isValid():
            return
        addr = extract_asm_line_address(block.text())
        if addr is None:
            self.statusBar().showMessage("Закладки ставятся на строки с 0x-адресом инструкции.")
            return
        added = self.analysis_db.toggle_bookmark(addr)
        self._persist_analysis_db()
        self._sync_asm_bookmarks()
        self.statusBar().showMessage(f"Закладка {addr} {'добавлена' if added else 'снята'}.")

    def _resolve_symbol_at_asm_cursor(self) -> tuple[str | None, str | None, str]:
        """Возвращает (kind, key_or_addr, display_name) для текущей строки/слова в ASM."""
        cursor = self.asm_editor.textCursor()
        line_text = cursor.block().text()
        word = self.asm_editor.word_under_cursor()
        label = extract_asm_label(line_text)
        addr = extract_asm_line_address(line_text)

        # 1. Проверяем функции (по оригинальному или переименованному имени)
        for candidate in (word, label):
            if not candidate:
                continue
            for fn in self.analysis_db.functions.values():
                rinfo = self.analysis_db.resolve_function_name(fn.address_hex)
                rname = str(rinfo.get("name") or fn.original_name)
                if candidate in (fn.original_name, rname, fn.address_hex):
                    return ("function", fn.address_hex, rname)
            # 2. Проверяем переменные / глобальные символы
            for sk, sv in self.analysis_db.symbols.items():
                if sv.kind == "function":
                    continue
                rs = self.analysis_db.resolve_symbol(sk)
                rname = str((rs or {}).get("name") or sv.original_name)
                if candidate in (sv.original_name, rname, sk):
                    return ("variable", sk, rname)

        # 3. Функция или переменная по адресу строки
        if addr is not None:
            fn = self.analysis_db.functions.get(addr)
            if fn is not None:
                rinfo = self.analysis_db.resolve_function_name(addr)
                return ("function", addr, str(rinfo.get("name") or fn.original_name))
            return ("address", addr, addr)

        return (None, None, "")

    def _on_asm_overlay_shortcut(self, key: str) -> None:
        if key == "N":
            self._asm_rename_at_cursor()
        elif key == ";":
            self._asm_edit_comment_at_cursor("eol")
        elif key == ":":
            self._asm_edit_comment_at_cursor("pre")
        elif key == "X":
            self._asm_show_xrefs_at_cursor()
        elif key == "P":
            self._asm_promote_at_cursor()

    def _show_asm_context_menu(self, pos) -> None:
        menu = QMenu(self)
        kind, key, disp = self._resolve_symbol_at_asm_cursor()
        addr = extract_asm_line_address(self.asm_editor.textCursor().block().text())

        act_rename = menu.addAction(f"Переименовать «{disp or '...'}» (N)")
        act_rename.setEnabled(kind in ("function", "variable"))
        act_rename.triggered.connect(self._asm_rename_at_cursor)

        act_eol = menu.addAction("Комментарий в конце строки (;)")
        act_eol.setEnabled(addr is not None)
        act_eol.triggered.connect(lambda: self._asm_edit_comment_at_cursor("eol"))

        act_pre = menu.addAction("Комментарий перед строкой (:)")
        act_pre.setEnabled(addr is not None)
        act_pre.triggered.connect(lambda: self._asm_edit_comment_at_cursor("pre"))

        act_xrefs = menu.addAction("Перекрёстные ссылки Xrefs (X)")
        act_xrefs.setEnabled(kind is not None or addr is not None)
        act_xrefs.triggered.connect(self._asm_show_xrefs_at_cursor)

        act_bm = menu.addAction("Поставить / снять закладку (Ctrl+B)")
        act_bm.setEnabled(addr is not None)
        act_bm.triggered.connect(lambda: self._on_asm_bookmark_toggled(self.asm_editor.textCursor().blockNumber() + 1))

        act_promote = menu.addAction("Подтвердить имя в слой user (P)")
        act_promote.setEnabled(kind in ("function", "variable"))
        act_promote.triggered.connect(self._asm_promote_at_cursor)

        menu.addSeparator()
        act_cfg = menu.addAction("Показать CFG функции в графе")
        act_cfg.setEnabled(addr is not None or kind == "function")
        act_cfg.triggered.connect(self._asm_show_cfg_at_cursor)

        act_decomp = menu.addAction("Декомпилировать в C (Rizin / rz-ghidra)")
        orig_fw = self.pm.get_original_firmware_path() if self.current_project_dir else None
        act_decomp.setEnabled(addr is not None and orig_fw is not None and orig_fw.is_file())
        act_decomp.triggered.connect(self._asm_decompile_at_cursor)

        menu.addSeparator()
        std_menu = self.asm_editor.createStandardContextMenu()
        for act in std_menu.actions():
            menu.addAction(act)
        menu.exec(self.asm_editor.mapToGlobal(pos))
        std_menu.deleteLater()

    def _asm_rename_at_cursor(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        kind, key, disp = self._resolve_symbol_at_asm_cursor()
        if kind not in ("function", "variable") or not key:
            self.statusBar().showMessage("Поставьте курсор на функцию или переменную (RAM/SRAM).")
            return
        new_name, ok = QInputDialog.getText(
            self,
            "Переименовать символ",
            f"Новое имя для «{key}» (слой user):",
            text=disp,
        )
        if not ok or not new_name.strip():
            return
        try:
            if kind == "function":
                self.analysis_db.set_function_name(key, new_name.strip(), layer="user")
            else:
                sym = self.analysis_db.symbols.get(key)
                if sym is None:
                    return
                self.analysis_db.set_variable_name(
                    sym.original_name,
                    new_name.strip(),
                    scope=sym.scope,
                    kind=sym.kind,
                    var_type=sym.var_type,
                    layer="user",
                )
        except Exception as exc:
            QMessageBox.warning(self, "Ошибка переименования", str(exc))
            return
        self._persist_analysis_db()
        self._refresh_analysis_views()
        self.statusBar().showMessage(f"{key} → {new_name.strip()} [user]")

    def _asm_edit_comment_at_cursor(self, kind: str = "eol") -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        addr = extract_asm_line_address(self.asm_editor.textCursor().block().text())
        if addr is None:
            self.statusBar().showMessage("В текущей строке нет 0x-адреса инструкции.")
            return
        existing_info = self.analysis_db.resolve_comment(addr, kind=kind)
        existing = str((existing_info or {}).get("text") or "")
        title = "Комментарий перед строкой" if kind == "pre" else "Комментарий в конце строки"
        text, ok = QInputDialog.getText(
            self,
            title,
            f"Адрес {addr} (оставьте пустым, чтобы удалить [user]-комментарий):",
            text=existing or "",
        )
        if not ok:
            return
        cleaned = text.strip()
        if not cleaned:
            self.analysis_db.delete_comment(addr, kind=kind, layer="user")
        else:
            self.analysis_db.set_comment(addr, cleaned, kind=kind, layer="user")
        self._persist_analysis_db()
        if not self._overlay_enabled and cleaned:
            self.chk_overlay.setChecked(True)
        else:
            self._refresh_analysis_views()
        self.statusBar().showMessage(f"Комментарий ({kind}) для {addr} обновлён.")

    def _asm_promote_at_cursor(self) -> None:
        kind, key, _ = self._resolve_symbol_at_asm_cursor()
        if kind == "function" and key:
            self.action_promote_symbol(f"func:{key}")
        elif kind == "variable" and key:
            self.action_promote_symbol(key)
        else:
            self.statusBar().showMessage("Курсор не на символе из AnalysisDB.")

    def _asm_show_xrefs_at_cursor(self) -> None:
        kind, key, disp = self._resolve_symbol_at_asm_cursor()
        target_addr: str | None = None
        if kind == "function" and key in self.analysis_db.functions:
            target_addr = self.analysis_db.functions[key].address_hex
        elif kind == "variable" and key in self.analysis_db.symbols:
            target_addr = self.analysis_db.symbols[key].address_hex
        elif kind == "address":
            target_addr = key
        else:
            target_addr = extract_asm_line_address(self.asm_editor.textCursor().block().text())
        if not target_addr:
            self.statusBar().showMessage("Не удалось определить адрес для поиска Xrefs.")
            return
        xrefs = self.analysis_db.get_xrefs(target_addr)
        if not xrefs:
            QMessageBox.information(
                self,
                "Xrefs",
                f"Входящих ссылок на {disp or target_addr} ({target_addr}) не найдено.\n"
                "(Если автоанализ ещё не запускался — нажмите «Автоанализ (без AI)».)",
            )
            return
        dlg = XrefsDialog(disp or target_addr, target_addr, xrefs, parent=self)
        dlg.address_selected.connect(self._jump_to_asm_target)
        dlg.exec()

    def _asm_show_cfg_at_cursor(self) -> None:
        kind, key, _ = self._resolve_symbol_at_asm_cursor()
        target = ""
        if kind == "function" and key in self.analysis_db.functions:
            target = self.analysis_db.functions[key].address_hex
        if not target:
            addr_hex = extract_asm_line_address(self.asm_editor.textCursor().block().text())
            if addr_hex:
                addr_int, _ = normalize_address(addr_hex)
                best = None
                for fn in self.analysis_db.functions.values():
                    if fn.address <= addr_int:
                        if best is None or fn.address > best.address:
                            best = fn
                target = best.address_hex if best is not None else addr_hex
        if not target:
            self.statusBar().showMessage("Не удалось определить функцию для построения CFG.")
            return
        self.graph_widget.set_data(self.analysis_db, self._raw_asm_cache)
        self.graph_widget.show_function_cfg(target)
        self.left_tabs.setCurrentWidget(self.graph_widget)

    def action_rizin_import(self) -> None:
        orig_fw = self.pm.get_original_firmware_path() if self.current_project_dir else None
        if orig_fw is None or not orig_fw.is_file():
            QMessageBox.warning(self, "Внимание", "Сначала откройте проект с оригинальной прошивкой.")
            return
        ans = QMessageBox.question(
            self,
            "Импорт анализа Rizin",
            "Запустить Rizin (aflj / afvj / axj) и загрузить результаты в слой 'imported'?\n\n"
            "Также выполнить пакетную декомпиляцию через rz-ghidra (pdg, до 25 функций)?",
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No
            | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.No,
        )
        if ans == QMessageBox.StandardButton.Cancel:
            return
        self._start_worker(
            "rizin_import",
            "Импорт анализа Rizin (aflj / afvj / axj)...",
            firmware_path=orig_fw,
            mcu_type=self.current_mcu,
            include_decompile=(ans == QMessageBox.StandardButton.Yes),
            custom_rizin_path=config.get("custom_rizin_path") or None,
        )

    def _asm_decompile_at_cursor(self) -> None:
        orig_fw = self.pm.get_original_firmware_path() if self.current_project_dir else None
        if orig_fw is None or not orig_fw.is_file():
            QMessageBox.warning(self, "Внимание", "Сначала откройте проект с оригинальной прошивкой.")
            return
        kind, key, _ = self._resolve_symbol_at_asm_cursor()
        addr_hex = None
        if kind == "function" and key in self.analysis_db.functions:
            addr_hex = self.analysis_db.functions[key].address_hex
        if not addr_hex:
            addr_hex = extract_asm_line_address(self.asm_editor.textCursor().block().text())
        if not addr_hex:
            self.statusBar().showMessage("Не удалось определить адрес функции для декомпиляции.")
            return
        addr_int, _ = normalize_address(addr_hex)
        self._start_worker(
            "rizin_decompile",
            f"Декомпиляция {addr_hex} через Rizin + rz-ghidra...",
            firmware_path=orig_fw,
            address=addr_int,
            mcu_type=self.current_mcu,
            custom_rizin_path=config.get("custom_rizin_path") or None,
        )

    def action_export_renamed_asm(self) -> None:
        raw = self._get_raw_asm()
        if not raw.strip():
            QMessageBox.warning(self, "Внимание", "Нет ASM для экспорта.")
            return
        rendered = self._render_asm_overlay(raw) if self._overlay_enabled else self.analysis_db.export_renamed_asm(raw)[0]
        default_dir = str(self.current_project_dir) if self.current_project_dir else ""
        out_path, _ = QFileDialog.getSaveFileName(
            self,
            "Экспортировать аннотированный ASM",
            os.path.join(default_dir, "firmware_annotated.asm") if default_dir else "firmware_annotated.asm",
            "Assembly (*.asm *.S *.s);;All (*.*)",
        )
        if not out_path:
            return
        try:
            Path(out_path).write_text(rendered, encoding="utf-8")
            self.statusBar().showMessage(f"ASM экспортирован: {out_path}")
        except Exception as exc:
            QMessageBox.critical(self, "Ошибка экспорта", str(exc))

    def _refresh_cpp_outline(self) -> None:
        items = extract_cpp_outline(self.cpp_editor.toPlainText())
        self.cpp_outline_combo.blockSignals(True)
        self.cpp_outline_combo.clear()
        if not items:
            self.cpp_outline_combo.addItem("(оглавление)", -1)
        else:
            for item in items:
                self.cpp_outline_combo.addItem(f"{item['name']}  :{item['line']}", int(item["line"]))
        self.cpp_outline_combo.blockSignals(False)

    def _on_cpp_outline_selected(self, index: int) -> None:
        line_no = self.cpp_outline_combo.itemData(index)
        if isinstance(line_no, int) and line_no > 0:
            self.cpp_editor.goto_line(line_no)

    def _goto_cpp_symbol(self, token: str) -> None:
        line_no = find_cpp_definition(self.cpp_editor.toPlainText(), token)
        if line_no is None:
            self.statusBar().showMessage(f"Определение «{token}» в C++ не найдено.")
            return
        self.cpp_editor.goto_line(line_no)
        self.statusBar().showMessage(f"C++: {token} → строка {line_no}")

    def action_check_cpp_syntax(self) -> None:
        code = self.cpp_editor.toPlainText()
        if not code.strip():
            QMessageBox.warning(self, "Внимание", "Редактор C++ пуст.")
            return
        self._start_worker(
            "check_syntax",
            "Проверка синтаксиса C++ (avr-g++ -fsyntax-only)...",
            compiler=self.compiler,
            cpp_code=code,
            mcu_type=self.current_mcu,
            f_cpu=self.current_f_cpu,
        )

    def action_generate_c_skeleton(self) -> None:
        if not self.analysis_db.functions and not self.analysis_db.symbols:
            QMessageBox.information(
                self,
                "C-скелет",
                "В AnalysisDB пока нет функций или переменных.\n"
                "Сначала выполните дизассемблирование и нажмите «Автоанализ (без AI)».",
            )
            return
        if self.cpp_editor.toPlainText().strip():
            ans = QMessageBox.question(
                self,
                "Заменить код в редакторе C++?",
                "В редакторе C++ уже есть код. Заменить его новым сгенерированным C-скелетом?\n"
                "(Несохранённые изменения будут потеряны.)",
            )
            if ans != QMessageBox.StandardButton.Yes:
                return
        skeleton = generate_c_skeleton(
            self.analysis_db,
            mcu_type=self.current_mcu,
            f_cpu=self.current_f_cpu,
            board_id=self.current_board_id,
        )
        self.cpp_editor.setPlainText(skeleton)
        self._refresh_cpp_outline()
        self.statusBar().showMessage("Оффлайн C/C++ скелет сгенерирован из AnalysisDB.")

    def action_compile_cpp(self):
        code = self.cpp_editor.toPlainText()
        if not code.strip():
            return

        if is_analysis_skeleton_source(code):
            answer = QMessageBox.warning(
                self,
                "Компиляция каркаса анализа",
                "Этот файл — автоматически созданный каркас: тела функций содержат TODO, "
                "а точка входа может быть технической заглушкой. Успешная компиляция даст HEX, "
                "но не восстановленную прошивку и не подтверждение её поведения.\n\n"
                "Продолжить только для проверки компилятора/каркаса?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        if not self.current_project_dir:
            QMessageBox.warning(self, "Внимание", "Сначала создайте или откройте проект.")
            return

        prof = get_mcu_profile(self.current_mcu) or {}
        if prof.get("architecture") != "avr":
            QMessageBox.information(
                self,
                "Компиляция C++",
                f"Встроенная компиляция C++ пока поддерживает только AVR (выбран {self.current_mcu}).",
            )
            return

        try:
            self.pm.save_reconstructed_cpp(code)
        except Exception as exc:
            QMessageBox.critical(self, "Build Error", str(exc))
            return

        out_hex = self.current_project_dir / "reconstructed_src" / "reconstructed.hex"
        self._start_worker(
            "compile_cpp",
            tr("status_compile_progress"),
            compiler=self.compiler,
            cpp_code=code,
            output_hex=out_hex,
            mcu_type=self.current_mcu,
            f_cpu=self.current_f_cpu,
        )

    def action_show_picsimlab_io(self):
        """Fetch PICSimLab's declared board/part objects and physical pin listing."""
        self._start_worker(
            "picsimlab_io_inventory",
            "Чтение списка объектов I/O из PICSimLab…",
        )

    def action_compare_io_picsimlab(self):
        """Run the same declared I/O scenario against original and reconstructed HEX."""
        profile = get_mcu_profile(self.current_mcu) or {}
        if profile.get("architecture") != "avr":
            QMessageBox.information(self, "PICSimLab I/O", "Сравнение через этот адаптер пока ограничено AVR-профилями.")
            return
        if not self.current_project_dir:
            QMessageBox.warning(self, "PICSimLab I/O", "Сначала откройте проект.")
            return
        original_hex = self.pm.get_original_firmware_path()
        reconstructed_hex = self.current_project_dir / "reconstructed_src" / "reconstructed.hex"
        if not original_hex or not reconstructed_hex.is_file():
            QMessageBox.warning(self, "PICSimLab I/O", "Нужны исходный HEX проекта и собранный reconstructed.hex.")
            return

        from core.emulator.picsimlab_controller import PICSimLabController, PICSimLabError
        controller = PICSimLabController(timeout=1.0)
        try:
            inventory = controller.get_io_inventory()
        except PICSimLabError as exc:
            QMessageBox.warning(
                self, "PICSimLab недоступен",
                "Сначала запустите PICSimLab и убедитесь, что доступен локальный интерфейс управления.\n\n" + str(exc),
            )
            return
        processor = ""
        for line in inventory["objects"].splitlines():
            if line.strip().lower().startswith("processor:"):
                processor = line.split(":", 1)[1].strip().lower()
                break
        if processor and processor != self.current_mcu.lower():
            QMessageBox.warning(
                self, "MCU не совпадает",
                f"PICSimLab сообщает {processor}, а в IDE выбран {self.current_mcu}. "
                "Выберите правильную плату в PICSimLab; IDE не будет угадывать MCU.",
            )
            return
        options = controller.io_options(inventory)
        if not options["outputs"]:
            QMessageBox.warning(self, "PICSimLab I/O", "PICSimLab не сообщил ни одного доступного выходного объекта.")
            return

        scenario_path = self.current_project_dir / "verification" / "picsimlab_io_tests.json"
        initial_steps = []
        if scenario_path.is_file():
            try:
                saved = json.loads(scenario_path.read_text(encoding="utf-8"))
                initial_steps = saved.get("steps", []) if isinstance(saved, dict) else []
                if not isinstance(initial_steps, list):
                    raise ValueError("Поле steps должно быть списком.")
            except Exception as exc:
                QMessageBox.warning(self, "Сценарий I/O", f"Не удалось прочитать сохранённый сценарий: {exc}")
                return

        dialog = PICSimLabScenarioDialog(
            options["inputs"], options["outputs"], initial_steps=initial_steps, parent=self
        )
        if dialog.exec() != 1:
            return
        try:
            steps = dialog.get_steps()
            scenario_path.parent.mkdir(parents=True, exist_ok=True)
            scenario_path.write_text(
                json.dumps({"steps": steps}, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        except Exception as exc:
            QMessageBox.warning(self, "Сценарий I/O", str(exc))
            return

        executable = str(config.get("custom_picsimlab_path", "") or "").strip()
        if not executable or not Path(executable).is_file():
            executable, _ = QFileDialog.getOpenFileName(
                self, "Выберите PICSimLab", "", "PICSimLab executable (PICSimLab.exe picsimlab.exe);;All files (*.*)"
            )
            if not executable:
                return
            config.update({"custom_picsimlab_path": executable})

        self._start_worker(
            "picsimlab_compare_io",
            "Сравнение I/O в PICSimLab: исходный и восстановленный HEX…",
            executable=executable,
            original_hex=original_hex,
            reconstructed_hex=reconstructed_hex,
            mcu_type=self.current_mcu,
            steps=steps,
        )

    def action_run_picsimlab(self):
        """Load a selected firmware in the user's external PICSimLab workspace."""
        profile = get_mcu_profile(self.current_mcu) or {}
        if profile.get("architecture") != "avr":
            QMessageBox.information(self, "PICSimLab", "Запуск через этот адаптер пока ограничен AVR-профилями.")
            return

        default_hex = ""
        if self.current_project_dir:
            candidate = self.current_project_dir / "reconstructed_src" / "reconstructed.hex"
            if candidate.is_file():
                default_hex = str(candidate)
            else:
                original = self.pm.get_original_firmware_path()
                if original:
                    default_hex = str(original)
        firmware_path, _ = QFileDialog.getOpenFileName(
            self, "Выберите HEX для PICSimLab", default_hex,
            "Firmware (*.hex *.ihx *.bin);;All files (*.*)",
        )
        if not firmware_path:
            return

        executable = str(config.get("custom_picsimlab_path", "") or "").strip()
        if not executable or not Path(executable).is_file():
            executable, _ = QFileDialog.getOpenFileName(
                self, "Выберите PICSimLab", "", "PICSimLab executable (PICSimLab.exe picsimlab.exe);;All files (*.*)"
            )
            if not executable:
                return
            config.update({"custom_picsimlab_path": executable})

        self._start_worker(
            "picsimlab_run",
            "Подключение к PICSimLab, загрузка HEX и запуск…",
            executable=executable,
            firmware_path=firmware_path,
            mcu_type=self.current_mcu,
        )

    def action_verify_io(self):
        if not self.current_project_dir:
            QMessageBox.warning(self, "Внимание", "Сначала создайте или откройте проект.")
            return

        orig_fw = self.pm.get_original_firmware_path()
        if orig_fw is None:
            QMessageBox.warning(self, "Внимание", "В проекте не найден оригинал прошивки.")
            return

        rec_hex = self.current_project_dir / "reconstructed_src" / "reconstructed.hex"
        if not rec_hex.is_file():
            QMessageBox.warning(self, "Внимание", "Сначала скомпилируйте C++ код.")
            return

        self._start_worker(
            "verify_io",
            tr("status_io_progress"),
            verifier=self.verifier,
            orig_hex=orig_fw,
            rec_hex=rec_hex,
            mcu_type=self.current_mcu,
        )

    def _on_worker_finished(self, data: dict):
        w_type = data.get("type")
        res = data.get("result") or {}

        if w_type in ("disasm_verify", "reasm_verify"):
            disasm = res.get("disassembly")
            if isinstance(disasm, dict) and "asm_text" in disasm:
                self.disasm_meta = disasm
                prof = get_mcu_profile(self.current_mcu) or {}
                self.analysis_db.sync_from_disassembly(
                    disasm,
                    mcu_type=self.current_mcu,
                    architecture=str(prof.get("architecture", "unknown")),
                )
                self._persist_analysis_db()
                self._set_raw_asm(disasm["asm_text"])
                self._refresh_analysis_views()

            if res.get("success") and res.get("read_only"):
                bname = str(data.get("backend_name") or self.backend.backend_id)
                note = str(res.get("note", ""))
                self.ai_dock.set_v1_read_only(bname, note)
                self._auto_commit(f"Disassemble firmware ({bname})")
                self.statusBar().showMessage(note or f"Дизассемблирование завершено ({bname}, read-only).")
            elif res.get("success") and res.get("verification"):
                v = res["verification"]
                is_exact = bool(v["is_exact_match"])
                self.ai_dock.set_v1_status(
                    is_exact, v["match_percent_bits"], v["sha256_original"]
                )
                try:
                    self.pm.update_verification_status(asm_bit_exact=is_exact)
                except Exception:
                    pass
                commit_label = "Disassemble & verify ASM" if w_type == "disasm_verify" else "Reassemble & verify ASM"
                self._auto_commit(f"{commit_label} ({v['match_percent_bits']:.2f}%)")
                if is_exact:
                    self.statusBar().showMessage(tr("msg_v1_ok"))
                else:
                    self.statusBar().showMessage(
                        f"{tr('msg_v1_fail')} ({v['match_percent_bits']:.2f}%)"
                    )
            else:
                self.statusBar().showMessage("Ошибка дизассемблирования / сборки.")
                QMessageBox.critical(self, "Ошибка", str(res.get("error", "Неизвестная ошибка.")))

        elif w_type == "agent_run":
            run_res = res.get("run")
            if run_res is None:
                return
            self.ai_dock.append_agent_log(run_res.format_trace())
            review_mode = bool(res.get("review", False))
            if run_res.success:
                self.agent_history = list(run_res.updated_history or [])

            if run_res.success and not run_res.read_only and res.get("db_dict"):
                proposed = list(run_res.proposed_changes or [])
                if review_mode and proposed:
                    dlg = AgentReviewDialog(proposed, self)
                    if dlg.exec():
                        selected = dlg.selected_changes()
                        target_layer = "user" if dlg.promote_to_user() else "ai"
                        goal_short = str(res.get("goal") or "")[:50]
                        applied_info = apply_proposed_changes(
                            self.analysis_db,
                            selected,
                            target_layer=target_layer,
                            label=f"AI Agent (reviewed): {goal_short}",
                        )
                        self._persist_analysis_db()
                        self._refresh_analysis_views()
                        self._auto_commit(f"AI Agent: {applied_info['applied']} changes ({target_layer})")
                        self.ai_dock.append_agent_log(
                            f"[Ревью] Применено {applied_info['applied']} из {len(proposed)} правок (слой {target_layer})."
                        )
                        self.statusBar().showMessage(
                            f"Применено {applied_info['applied']} правок агента после ревью."
                        )
                    else:
                        self.ai_dock.append_agent_log("[Ревью] Все предложенные правки отклонены.")
                        self.statusBar().showMessage("Правки AI-агента отклонены пользователем.")
                else:
                    self.analysis_db = AnalysisDB.from_dict(res["db_dict"])
                    self._persist_analysis_db()
                    self._refresh_analysis_views()
                    if run_res.changes_count > 0:
                        self._auto_commit(f"AI Agent: {run_res.changes_count} changes")
                    self.statusBar().showMessage(
                        f"Агент завершил работу: шагов {run_res.steps_used}, "
                        f"изменений {run_res.changes_count} (перекрыто: {run_res.shadowed_count})."
                    )
            elif run_res.success:
                self.statusBar().showMessage(f"Агент завершил анализ (шагов: {run_res.steps_used}).")
            elif run_res.cancelled:
                self.statusBar().showMessage("Запуск агента отменён; изменения откачены.")
            else:
                self.statusBar().showMessage(f"Ошибка агента: {run_res.error}")
                QMessageBox.warning(self, "Ошибка AI-агента", run_res.error)

        elif w_type == "compile_cpp":
            if res.get("success"):
                self._auto_commit("Compile C++ to HEX")
                self.statusBar().showMessage("C++ скомпилирован в HEX.")
                QMessageBox.information(
                    self,
                    "Компиляция успешна",
                    "C++ скомпилирован в .HEX. Это подтверждает успешную сборку, "
                    "но само по себе не доказывает функциональную эквивалентность прошивке.",
                )
            else:
                self.statusBar().showMessage("Ошибка компиляции C++.")
                QMessageBox.critical(self, "Build Error", f"Ошибка компиляции:\n{res.get('error')}")

        elif w_type == "dump_mcu":
            tmp_path = Path(res["temp_output"]) if res.get("temp_output") else None
            tmp_eeprom = Path(res["temp_eeprom"]) if res.get("temp_eeprom") else None
            dump_res = res.get("dump") or {}
            sec_res = res.get("security")
            eeprom_res = res.get("eeprom")
            touch_warnings = list(res.get("touch_warnings") or [])
            try:
                if dump_res.get("success") and tmp_path and tmp_path.is_file():
                    saved_path, sha256 = self.pm.save_original_firmware(tmp_path)
                    self.current_mcu = str(res.get("mcu_type", self.current_mcu))
                    self._set_mcu_selector(self.current_mcu)
                    if res.get("board_id"):
                        bid = str(res["board_id"])
                        self.current_board_id = None if bid == "custom_avr" else bid
                    if res.get("f_cpu"):
                        self.current_f_cpu = int(res["f_cpu"])
                    else:
                        prof = get_mcu_profile(self.current_mcu) or {}
                        self.current_f_cpu = int(prof.get("f_cpu", self.current_f_cpu))
                    try:
                        self.pm.update_board_settings(
                            mcu_type=self.current_mcu,
                            board_id=self.current_board_id,
                            f_cpu=self.current_f_cpu,
                        )
                    except Exception:
                        pass
                    self._update_backend_status_label()
                    self.analysis_db.firmware_sha256 = sha256
                    self._persist_analysis_db()
                    self.disasm_meta = None
                    self._reload_binary_inspector()
                    lines = [f"{tr('msg_backup_ok')}\n{sha256}", f"Файл: {saved_path.name}"]
                    if isinstance(sec_res, dict) and sec_res.get("success"):
                        sinfo = sec_res.get("security_info") or {}
                        lines.append(f"Lock-биты: {sinfo.get('raw_value')} — {sinfo.get('description')}")
                        fuses = sec_res.get("fuses") or {}
                        if fuses:
                            fuse_str = ", ".join(f"{k}={v}" for k, v in fuses.items())
                            fuse_note = (
                                " (не подтверждены: загрузчик мог вернуть заглушки)"
                                if sec_res.get("fuses_unverified") else ""
                            )
                            lines.append(f"Fuse-биты{fuse_note}: {fuse_str}")
                        for w in sec_res.get("warnings") or []:
                            lines.append(f"⚠ {w}")
                    elif isinstance(sec_res, dict) and sec_res.get("error"):
                        lines.append(f"⚠ Lock/Fuse: {sec_res['error']}")
                    if isinstance(eeprom_res, dict):
                        if eeprom_res.get("success") and tmp_eeprom and tmp_eeprom.is_file():
                            ee_saved, ee_sha = self.pm.save_eeprom_dump(tmp_eeprom)
                            ee_note = "пуста (всё 0xFF)" if eeprom_res.get("is_all_ff") else f"занято {eeprom_res.get('used_bytes')} / {eeprom_res.get('total_bytes')} Б"
                            lines.append(f"EEPROM: сохранена в {ee_saved.name} ({ee_note}), SHA-256: {ee_sha[:16]}...")
                        elif eeprom_res.get("error"):
                            lines.append(f"⚠ EEPROM: {eeprom_res['error']}")
                    for w in touch_warnings + list(dump_res.get("warnings") or []):
                        lines.append(f"⚠ {w}")
                    self.statusBar().showMessage(f"Дамп считан и защищён от перезаписи: {saved_path.name}")
                    QMessageBox.information(self, "Dump OK", "\n\n".join(lines))
                    answer = QMessageBox.question(
                        self,
                        "Следующий шаг",
                        tr("dump_disasm_prompt"),
                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                        QMessageBox.StandardButton.Yes,
                    )
                    self._pending_disasm_after_dump = answer == QMessageBox.StandardButton.Yes
                else:
                    err = str(dump_res.get("error", "Не удалось считать Flash."))
                    if isinstance(sec_res, dict) and sec_res.get("success"):
                        sinfo = sec_res.get("security_info") or {}
                        if sinfo.get("is_read_protected"):
                            err += f"\n\nLock-биты: {sinfo.get('description')}"
                        for w in sec_res.get("warnings") or []:
                            err += f"\n⚠ {w}"
                    for w in touch_warnings:
                        err += f"\n⚠ {w}"
                    self.statusBar().showMessage("Ошибка чтения прошивки с платы.")
                    QMessageBox.critical(self, "Ошибка чтения МК", err)
            except Exception as exc:
                QMessageBox.critical(self, "Ошибка сохранения дампа", str(exc))
            finally:
                for tp in (tmp_path, tmp_eeprom):
                    if tp is not None:
                        try:
                            tp.unlink(missing_ok=True)
                        except OSError:
                            pass

        elif w_type == "flash_mcu":
            f_res = res.get("flash") or {}
            fname = str(res.get("firmware_name") or "firmware")
            mcu = str(res.get("mcu_type") or self.current_mcu)
            if f_res.get("success"):
                ver_txt = "и верифицирована" if f_res.get("verified") else "(без верификации)"
                lines = [
                    f"Прошивка «{fname}» успешно записана {ver_txt} в {mcu}!",
                    f"Записано байт: {f_res.get('bytes_written', 0)} · порт: {f_res.get('resolved_port')}",
                ]
                for w in f_res.get("warnings") or []:
                    lines.append(f"⚠ {w}")
                self.statusBar().showMessage(f"Прошивка {fname} записана в {mcu}.")
                QMessageBox.information(self, "Flash OK", "\n\n".join(lines))
            else:
                self.statusBar().showMessage("Ошибка записи прошивки во Flash.")
                QMessageBox.critical(self, "Ошибка прошивки МК", str(f_res.get("error", "Неизвестная ошибка.")))

        elif w_type == "ai_reconstruct":
            annotated = res.get("annotated_functions") or []
            if annotated and self.current_project_dir:
                try:
                    self.pm.save_ai_annotations(annotated)
                except Exception:
                    pass
                try:
                    self.analysis_db.import_orchestrator_annotations(annotated)
                    self._persist_analysis_db()
                    self._refresh_analysis_views()
                except Exception:
                    pass

            all_bugs = []
            for f in annotated:
                analysis = f.get("analysis", {})
                if isinstance(analysis, dict):
                    all_bugs.extend(analysis.get("vulnerabilities_and_bugs") or [])
            if all_bugs:
                self.ai_dock.set_bugs(all_bugs)

            cpp_res = res.get("reconstructed_cpp") or {}
            notes_parts = []
            if isinstance(cpp_res, dict) and cpp_res.get("reconstruction_notes"):
                notes_parts.append(str(cpp_res["reconstruction_notes"]))
            summary_txt = res.get("annotations_summary") or ""
            if summary_txt:
                notes_parts.append("=== Аннотации функций и переменных ===\n" + summary_txt)
            if notes_parts:
                self.ai_dock.set_notes("\n\n".join(notes_parts))

            if res.get("success"):
                c_code = cpp_res.get("c_code", "") if isinstance(cpp_res, dict) else ""
                if c_code:
                    self.cpp_editor.setPlainText(c_code)
                    if self.current_project_dir:
                        try:
                            self.pm.save_reconstructed_cpp(c_code)
                        except Exception:
                            pass
                self._auto_commit("AI C++ reconstruction")
                self.statusBar().showMessage("AI Реконструкция завершена!")
            else:
                err = str(res.get("error", "Ошибка AI-реконструкции."))
                self.statusBar().showMessage(f"Ошибка AI: {err}")
                QMessageBox.warning(self, "Ошибка AI-реконструкции", err)

        elif w_type == "static_analyze":
            report = res.get("report")
            db_dict = res.get("db_dict")
            if isinstance(db_dict, dict):
                self.analysis_db = AnalysisDB.from_dict(db_dict)
                self._persist_analysis_db()
            if not self.chk_overlay.isChecked():
                self.chk_overlay.blockSignals(True)
                self.chk_overlay.setChecked(True)
                self.chk_overlay.blockSignals(False)
                self._raw_asm_cache = self.asm_editor.toPlainText()
                self._overlay_enabled = True
                self.asm_editor.setReadOnly(True)
                self.cmb_verbosity.setEnabled(True)
                self.chk_substitute.setEnabled(True)
                self.chk_hide_auto.setEnabled(True)
            self._refresh_analysis_views()
            if report is not None:
                self.ai_dock.set_notes(report.format_summary())
                self.ai_dock.tabs.setCurrentIndex(0)
                if report.cancelled:
                    self.statusBar().showMessage("Статический автоанализ отменён пользователем.")
                else:
                    extras = []
                    if report.signatures_matched:
                        extras.append(f"сиг={report.signatures_matched}")
                    if report.prototypes_inferred:
                        extras.append(f"прото={report.prototypes_inferred}")
                    if report.switches_found:
                        extras.append(f"switch={report.switches_found}")
                    if report.structs_found:
                        extras.append(f"struct={report.structs_found}")
                    if report.progmem_tables_found:
                        extras.append(f"PROGMEM={report.progmem_tables_found}")
                    extra_s = f", {', '.join(extras)}" if extras else ""
                    self.statusBar().showMessage(
                        f"Автоанализ завершён за {report.elapsed_s:.2f} с: "
                        f"SFR={report.sfr_hits}, ф-ций={report.functions_renamed}"
                        f"{extra_s}, Xrefs={report.xrefs_total}, находок={report.findings_added}."
                    )
                    self._auto_commit("Static auto-analysis [auto]")

        elif w_type == "check_syntax":
            if res.get("success"):
                warns = [d for d in (res.get("diagnostics") or []) if d.get("severity") == "warning"]
                extra = f" (предупреждений: {len(warns)})" if warns else ""
                self.statusBar().showMessage(f"✓ Синтаксис C++ корректен{extra}.")
                if warns:
                    msg = "\n".join(f"Строка {d['line']}: {d['message']}" for d in warns[:20])
                    QMessageBox.information(self, "Проверка синтаксиса OK", f"Ошибок нет.{extra}\n\n{msg}")
            else:
                diags = res.get("diagnostics") or []
                first_err = next((d for d in diags if d.get("severity") == "error" and d.get("line", 0) > 0), None)
                if first_err:
                    self.cpp_editor.goto_line(int(first_err["line"]))
                err_txt = str(res.get("error") or "Ошибки синтаксиса")
                self.statusBar().showMessage("✗ Найдены ошибки синтаксиса C++.")
                QMessageBox.warning(self, "Ошибки синтаксиса C++", err_txt[:3000])

        elif w_type == "rizin_import":
            if res.get("success"):
                rep = apply_rizin_analysis(self.analysis_db, res, layer="imported")
                self._refresh_analysis_views()
                self._persist_analysis_db()
                if data.get("include_decompile"):
                    bundle = build_decompiled_bundle(res, db=self.analysis_db)
                    if bundle.strip():
                        existing = self.cpp_editor.toPlainText()
                        if not existing.strip():
                            self.cpp_editor.setPlainText(bundle)
                        else:
                            self.cpp_editor.setPlainText(existing.rstrip() + "\n\n" + bundle)
                        self._refresh_cpp_outline()
                self.statusBar().showMessage(
                    f"Rizin импортирован: ф-ций {rep.functions_registered}, имён {rep.functions_renamed}, "
                    f"переменных {rep.vars_added}, xrefs {rep.xrefs_added}."
                )
                QMessageBox.information(self, "Импорт анализа Rizin", rep.format_summary())
            else:
                QMessageBox.warning(self, "Rizin", str(res.get("error") or "Ошибка анализа Rizin."))

        elif w_type == "rizin_decompile":
            if res.get("success"):
                code = str(res.get("code") or "").strip()
                if code:
                    header = f"\n// === Декомпиляция Rizin + rz-ghidra @ {res.get('address_hex')} ===\n"
                    existing = self.cpp_editor.toPlainText()
                    self.cpp_editor.setPlainText((existing.rstrip() + "\n" + header + code + "\n") if existing.strip() else (header + code + "\n"))
                    self._refresh_cpp_outline()
                    self.statusBar().showMessage(f"Декомпиляция {res.get('address_hex')} добавлена в редактор C++.")
                else:
                    QMessageBox.information(self, "Декомпиляция", "rz-ghidra вернул пустой результат.")
            else:
                QMessageBox.warning(self, "Rizin / rz-ghidra", str(res.get("error") or "Ошибка декомпиляции."))

        elif w_type == "picsimlab_io_inventory":
            inventory_text = (
                "=== info: доступные board/part I/O-объекты ===\n"
                + str(res.get("objects", ""))
                + "\n=== pinsl: физические контакты и направления ===\n"
                + str(res.get("pins", ""))
            )
            QInputDialog.getMultiLineText(
                self, "PICSimLab I/O-объекты",
                "Скопируйте точные имена объектов в сценарий I/O. IDE не выводит распиновку автоматически.",
                inventory_text,
            )

        elif w_type == "picsimlab_compare_io":
            matched = bool(res.get("matched_observations"))
            mismatch_count = int(res.get("mismatch_count", 0))
            if matched:
                self.statusBar().showMessage("PICSimLab I/O: все объявленные точки наблюдения совпали.")
                QMessageBox.information(
                    self, "PICSimLab I/O",
                    "Все явно заданные точки I/O совпали для этого сценария. "
                    "Это наблюдаемое совпадение ограниченного теста, не доказательство полной эквивалентности.",
                )
            else:
                self.statusBar().showMessage(f"PICSimLab I/O: найдено расхождений {mismatch_count}.")
                QMessageBox.warning(
                    self, "PICSimLab I/O",
                    json.dumps(res.get("mismatches", []), ensure_ascii=False, indent=2),
                )

        elif w_type == "picsimlab_run":
            if res.get("error"):
                QMessageBox.warning(self, "PICSimLab", str(res.get("error")))
                self.statusBar().showMessage("PICSimLab: запуск не выполнен.")
            else:
                self.statusBar().showMessage(f"PICSimLab: HEX загружен, MCU {res.get('mcu')}, симуляция запущена.")
                QMessageBox.information(
                    self, "PICSimLab",
                    f"HEX загружен в PICSimLab для {res.get('mcu')} и симуляция запущена.\n\n"
                    "Это запуск внешней симуляции, а не подтверждение эквивалентности прошивки.",
                )

        elif w_type == "verify_io":
            is_match = bool(res.get("is_io_match", False))
            match_pct = float(res.get("match_percent", 0.0))
            is_mock = bool(res.get("is_mock", False))
            inconclusive = bool(res.get("inconclusive", False))
            reason = str(res.get("reason", ""))

            self.ai_dock.set_v2_status(
                is_match,
                match_pct,
                is_mock=is_mock,
                inconclusive=inconclusive,
                reason=reason,
            )
            try:
                self.pm.update_verification_status(io_behavioral=is_match)
            except Exception:
                pass

            if is_mock:
                self.statusBar().showMessage(tr("msg_v2_unavailable"))
                QMessageBox.warning(self, "Эмулятор недоступен", reason or tr("msg_v2_unavailable"))
            elif is_match:
                self.statusBar().showMessage(tr("msg_v2_ok"))
            else:
                self.statusBar().showMessage(
                    f"I/O Верификация: {match_pct:.1f}% ({reason or 'есть расхождения'})."
                )

    def _toggle_terminal_dock(self):
        if self.dock_terminal.isVisible():
            self.dock_terminal.hide()
        else:
            self.dock_terminal.show()
            self.dock_terminal.raise_()

    def _toggle_ai_dock(self):
        if self.dock_ai.isVisible():
            self.dock_ai.hide()
        else:
            self.dock_ai.show()
            self.dock_ai.raise_()

    def _on_worker_error(self, err_msg: str):
        self.statusBar().showMessage(f"Ошибка: {err_msg}")
        QMessageBox.critical(self, "Ошибка исполнения", err_msg)

    def closeEvent(self, event):
        """Останавливает фоновые потоки и закрывает COM-порт до уничтожения окна."""
        try:
            self.dock_terminal.shutdown()
        except Exception:
            pass
        try:
            if getattr(self, "git_window", None) is not None:
                self.git_window.close()
        except Exception:
            pass

        if self.worker is not None and self.worker.isRunning():
            self.worker.request_cancel()
            if not self.worker.wait(2000):
                self.worker.terminate()
                self.worker.wait(500)

        super().closeEvent(event)
