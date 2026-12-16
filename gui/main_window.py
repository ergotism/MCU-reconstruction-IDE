# gui/main_window.py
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

from PySide6.QtCore import QThread, Qt, Signal
from PySide6.QtGui import QKeySequence
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDockWidget, QFileDialog, QHBoxLayout,
    QInputDialog, QLabel, QMainWindow, QMessageBox, QPushButton,
    QSplitter, QToolBar, QVBoxLayout, QWidget,
)

from core.ai.ai_orchestrator import AIOrchestrator
from core.ai.firmware_agent import FirmwareAgent
from core.analysis.analysis_db import AnalysisDB
from core.backends.base_backend import BaseBackend
from core.backends.registry import default_backend_registry
from core.behavioral_verifier import BehavioralVerifier
from core.config_manager import config
from core.cpp_compiler import CppCompiler
from core.emulator.emulator_engine import EmulatorEngine
from core.hardware_manager import HardwareManager
from core.i18n import tr
from core.mcu_profiles import MCU_PROFILES, get_mcu_profile
from core.project_manager import ProjectManager
from core.toolchain_finder import ToolchainFinder, ToolchainPaths

from gui.highlighters import AsmHighlighter, CppHighlighter
from gui.icons import create_app_icon
from gui.theme_manager import get_theme_stylesheet, normalize_theme_name
from gui.widgets.ai_dock import AIDockWidget
from gui.widgets.code_editor import CodeEditor
from gui.widgets.dump_mcu_dialog import DumpMcuDialog
from gui.widgets.help_dialog import HelpDialog
from gui.widgets.serial_dock import SerialDockWidget
from gui.widgets.settings_dialog import SettingsDialog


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
                    cancel_check=lambda: self.cancel_event.is_set() or self.isInterruptionRequested(),
                    on_event=self.progress.emit,
                )
                self.result_ready.emit({
                    "type": "agent_run",
                    "result": {
                        "run": run_res,
                        "db_dict": working_db.to_dict(),
                        "goal": self.kwargs["goal"],
                    },
                })

            elif self.action_name == "compile_cpp":
                compiler = self.kwargs["compiler"]
                res = compiler.compile_cpp(
                    self.kwargs["cpp_code"],
                    self.kwargs["output_hex"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                )
                self.result_ready.emit({"type": "compile_cpp", "result": res})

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
                tmp_out = Path(self.kwargs["temp_output"])

                security_res = None
                if check_sec:
                    security_res = hw.read_mcu_security_and_fuses(
                        port=port,
                        mcu_type=mcu_type,
                        programmer=programmer,
                        baudrate=baudrate,
                        include_fuses=True,
                    )

                dump_res = hw.dump_flash(
                    port=port,
                    output_path=tmp_out,
                    mcu_type=mcu_type,
                    programmer=programmer,
                    baudrate=baudrate,
                )
                self.result_ready.emit({
                    "type": "dump_mcu",
                    "result": {
                        "dump": dump_res,
                        "security": security_res,
                        "temp_output": str(tmp_out),
                        "mcu_type": mcu_type,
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
        self.analysis_db = AnalysisDB(
            mcu_type=self.current_mcu,
            architecture=str(prof.get("architecture", "avr")),
        )
        self._raw_asm_cache: str = ""
        self._overlay_enabled: bool = False
        self.disasm_meta: dict | None = None
        self.worker: PipelineWorker | None = None
        self._pipeline_actions: list = []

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
        provider = str(config.get("ai_provider", "openai")).strip().lower()
        api_key = None if provider == "ollama" else (config.get(f"{provider}_api_key") or None)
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
        self.file_menu.addSeparator()
        self.act_m_exit = self.file_menu.addAction(tr("menu_exit"), self.close)

        self.edit_menu = menu.addMenu(tr("menu_edit"))
        self.act_m_undo = self.edit_menu.addAction(tr("btn_undo_analysis"), self.action_undo_analysis)
        self.act_m_undo.setShortcut(QKeySequence("Ctrl+Alt+Z"))
        self.act_m_undo.setEnabled(False)
        self.act_m_redo = self.edit_menu.addAction(tr("btn_redo_analysis"), self.action_redo_analysis)
        self.act_m_redo.setShortcut(QKeySequence("Ctrl+Alt+Y"))
        self.act_m_redo.setEnabled(False)

        self.tools_menu = menu.addMenu(tr("menu_tools"))
        self.act_m_disasm = self.tools_menu.addAction(tr("btn_disasm_verify"), self.action_disasm_verify)
        self.act_m_reasm = self.tools_menu.addAction(tr("btn_reasm_verify"), self.action_reasm_verify)
        self.act_m_ai = self.tools_menu.addAction(tr("btn_ai_reconstruct"), self.action_ai_reconstruct)
        self.act_m_compile = self.tools_menu.addAction(tr("btn_compile_cpp"), self.action_compile_cpp)
        self.act_m_verify_io = self.tools_menu.addAction(tr("btn_verify_io"), self.action_verify_io)

        self._pipeline_actions.extend([
            self.act_m_dump,
            self.act_m_disasm,
            self.act_m_reasm,
            self.act_m_ai,
            self.act_m_compile,
            self.act_m_verify_io,
        ])

        self.act_m_settings = menu.addAction(tr("menu_settings"), self.open_settings)
        self.act_m_help = menu.addAction(tr("menu_help"), self.open_help)

    def _init_ui(self):
        theme_name = normalize_theme_name(str(config.get("theme", "dark")))
        splitter = QSplitter(Qt.Orientation.Horizontal)

        asm_container = QWidget()
        asm_lay = QVBoxLayout(asm_container)
        asm_lay.setContentsMargins(0, 0, 0, 0)
        asm_header = QHBoxLayout()
        asm_header.setContentsMargins(4, 2, 6, 2)
        self.lbl_tab_asm = QLabel(tr("tab_asm"))
        self.chk_overlay = QCheckBox(tr("btn_overlay_annotations"))
        self.chk_overlay.setToolTip("Показать комментарии и переименования из AnalysisDB (режим чтения)")
        self.chk_overlay.toggled.connect(self._on_overlay_toggled)
        asm_header.addWidget(self.lbl_tab_asm)
        asm_header.addStretch()
        asm_header.addWidget(self.chk_overlay)
        asm_lay.addLayout(asm_header)
        self.asm_editor = CodeEditor(theme_name=theme_name)
        self.asm_highlighter = AsmHighlighter(self.asm_editor.document(), theme_name=theme_name)
        asm_lay.addWidget(self.asm_editor)
        splitter.addWidget(asm_container)

        cpp_container = QWidget()
        cpp_lay = QVBoxLayout(cpp_container)
        cpp_lay.setContentsMargins(0, 0, 0, 0)
        self.lbl_tab_cpp = QLabel(f"  {tr('tab_cpp')}")
        cpp_lay.addWidget(self.lbl_tab_cpp)
        self.cpp_editor = CodeEditor(theme_name=theme_name)
        self.cpp_highlighter = CppHighlighter(self.cpp_editor.document(), theme_name=theme_name)
        cpp_lay.addWidget(self.cpp_editor)
        splitter.addWidget(cpp_container)

        splitter.setSizes([650, 700])
        self.setCentralWidget(splitter)

        self.dock_terminal = SerialDockWidget(self, theme_name=theme_name)
        self.dock_terminal.setWindowTitle(tr("dock_terminal"))
        self.dock_terminal.setObjectName("dock_terminal")
        self.serial_dock = self.dock_terminal
        self.addDockWidget(Qt.DockWidgetArea.BottomDockWidgetArea, self.dock_terminal)

        self.ai_dock = AIDockWidget(self, theme_name=theme_name)
        self.ai_dock.run_agent_requested.connect(self.action_run_agent)
        self.ai_dock.stop_agent_requested.connect(self.action_stop_agent)
        self.ai_dock.undo_requested.connect(self.action_undo_analysis)
        self.ai_dock.redo_requested.connect(self.action_redo_analysis)
        self.ai_dock.promote_symbol_requested.connect(self.action_promote_symbol)

        self.dock_ai = QDockWidget(tr("dock_ai"), self)
        self.dock_ai.setWidget(self.ai_dock)
        self.dock_ai.setObjectName("dock_ai")
        self.addDockWidget(Qt.DockWidgetArea.RightDockWidgetArea, self.dock_ai)

        toolbar = QToolBar("Main Toolbar")
        self.addToolBar(toolbar)

        self.act_t_new = toolbar.addAction(tr("btn_new_project"), self.action_new_project)
        self.act_t_open_proj = toolbar.addAction(tr("btn_open_project"), self.action_open_project)
        self.act_t_open_hex = toolbar.addAction(tr("btn_open_hex"), self.action_open_hex)
        self.act_t_dump = toolbar.addAction(tr("btn_dump_mcu"), self.action_dump_mcu)
        toolbar.addSeparator()

        self.mcu_selector = QComboBox()
        self.mcu_selector.setToolTip("Целевой профиль МК / ЭБУ")
        self.mcu_selector.setMaximumWidth(210)
        for key, prof in MCU_PROFILES.items():
            short = f"{key} ({prof.get('architecture', '')})"
            self.mcu_selector.addItem(short, key)
        idx = self.mcu_selector.findData(self.current_mcu)
        if idx >= 0:
            self.mcu_selector.setCurrentIndex(idx)
        self.mcu_selector.currentIndexChanged.connect(self._on_mcu_changed)
        toolbar.addWidget(self.mcu_selector)

        toolbar.addSeparator()
        self.act_t_disasm = toolbar.addAction(tr("btn_disasm_verify"), self.action_disasm_verify)
        self.act_t_reasm = toolbar.addAction(tr("btn_reasm_verify"), self.action_reasm_verify)
        self.act_t_ai = toolbar.addAction(tr("btn_ai_reconstruct"), self.action_ai_reconstruct)
        self.act_t_compile = toolbar.addAction(tr("btn_compile_cpp"), self.action_compile_cpp)
        self.act_t_verify_io = toolbar.addAction(tr("btn_verify_io"), self.action_verify_io)
        self._pipeline_actions.extend([
            self.act_t_dump,
            self.act_t_disasm,
            self.act_t_reasm,
            self.act_t_ai,
            self.act_t_compile,
            self.act_t_verify_io,
        ])
        toolbar.addSeparator()
        self.act_t_settings = toolbar.addAction(tr("btn_settings"), self.open_settings)

        toolbar.addSeparator()

        self.btn_toggle_terminal = QPushButton("⌨")
        self.btn_toggle_terminal.setObjectName("dockToggleBtn")
        self.btn_toggle_terminal.setToolTip(tr("dock_terminal"))
        self.btn_toggle_terminal.setFixedSize(28, 28)
        self.btn_toggle_terminal.setCheckable(True)
        self.btn_toggle_terminal.setChecked(True)
        self.btn_toggle_terminal.clicked.connect(self._toggle_terminal_dock)
        toolbar.addWidget(self.btn_toggle_terminal)

        self.btn_toggle_ai = QPushButton("🧠")
        self.btn_toggle_ai.setObjectName("dockToggleBtn")
        self.btn_toggle_ai.setToolTip(tr("dock_ai"))
        self.btn_toggle_ai.setFixedSize(28, 28)
        self.btn_toggle_ai.setCheckable(True)
        self.btn_toggle_ai.setChecked(True)
        self.btn_toggle_ai.clicked.connect(self._toggle_ai_dock)
        toolbar.addWidget(self.btn_toggle_ai)

        self.dock_terminal.visibilityChanged.connect(self.btn_toggle_terminal.setChecked)
        self.dock_ai.visibilityChanged.connect(self.btn_toggle_ai.setChecked)

        self.lbl_backend_status = QLabel()
        self.lbl_backend_status.setStyleSheet("padding: 0 8px; font-size: 11px;")
        self.statusBar().addPermanentWidget(self.lbl_backend_status)
        self.statusBar().showMessage(tr("status_ready"))

    def _update_backend_status_label(self) -> None:
        state = "OK" if self._backend_ready else "нет утилит"
        mode = "RT" if self.backend.supports_assembly else "RO"
        self.lbl_backend_status.setText(
            f"MCU: {self.current_mcu} | Backend: {self.backend.backend_id} [{mode}] ({state})"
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
        self.analysis_db.mcu_type = new_mcu
        self.analysis_db.architecture = str(prof.get("architecture", "unknown"))
        self._select_backend()
        self._update_backend_status_label()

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

    def _set_raw_asm(self, text: str) -> None:
        self._raw_asm_cache = text
        if self._overlay_enabled:
            self.asm_editor.setReadOnly(True)
            self.asm_editor.setPlainText(self.analysis_db.render_annotated_asm(text))
        else:
            self.asm_editor.setReadOnly(False)
            self.asm_editor.setPlainText(text)

    def _on_overlay_toggled(self, checked: bool) -> None:
        if checked and not self._overlay_enabled:
            self._raw_asm_cache = self.asm_editor.toPlainText()
            self._overlay_enabled = True
            self.asm_editor.setReadOnly(True)
            self.asm_editor.setPlainText(self.analysis_db.render_annotated_asm(self._raw_asm_cache))
        elif not checked and self._overlay_enabled:
            self._overlay_enabled = False
            self.asm_editor.setReadOnly(False)
            self.asm_editor.setPlainText(self._raw_asm_cache)

    def _refresh_analysis_views(self) -> None:
        self.ai_dock.set_symbols(self.analysis_db.list_resolved_symbols())
        hist_len = len(self.analysis_db.history_summary(limit=500))
        self.ai_dock.set_history_state(self.analysis_db.can_undo, self.analysis_db.can_redo, hist_len)
        self.act_m_undo.setEnabled(self.analysis_db.can_undo)
        self.act_m_redo.setEnabled(self.analysis_db.can_redo)
        if self.analysis_db.findings:
            self.ai_dock.set_bugs(self.analysis_db.list_findings())
        if self._overlay_enabled:
            self.asm_editor.setPlainText(self.analysis_db.render_annotated_asm(self._raw_asm_cache))

    def _persist_analysis_db(self) -> None:
        if self.current_project_dir:
            try:
                self.pm.save_analysis_db(self.analysis_db)
            except Exception:
                pass

    def retranslate_ui(self) -> None:
        """Обновляет все видимые тексты главного окна и доков без перезапуска."""
        self.setWindowTitle(tr("app_title"))

        self.file_menu.setTitle(tr("menu_file"))
        self.act_m_new.setText(tr("btn_new_project"))
        self.act_m_open_proj.setText(tr("btn_open_project"))
        self.act_m_open_hex.setText(tr("btn_open_hex"))
        self.act_m_dump.setText(tr("btn_dump_mcu"))
        self.act_m_exit.setText(tr("menu_exit"))

        self.edit_menu.setTitle(tr("menu_edit"))
        self.act_m_undo.setText(tr("btn_undo_analysis"))
        self.act_m_redo.setText(tr("btn_redo_analysis"))

        self.tools_menu.setTitle(tr("menu_tools"))
        self.act_m_disasm.setText(tr("btn_disasm_verify"))
        self.act_m_reasm.setText(tr("btn_reasm_verify"))
        self.act_m_ai.setText(tr("btn_ai_reconstruct"))
        self.act_m_compile.setText(tr("btn_compile_cpp"))
        self.act_m_verify_io.setText(tr("btn_verify_io"))

        self.act_m_settings.setText(tr("menu_settings"))
        self.act_m_help.setText(tr("menu_help"))

        self.act_t_new.setText(tr("btn_new_project"))
        self.act_t_open_proj.setText(tr("btn_open_project"))
        self.act_t_open_hex.setText(tr("btn_open_hex"))
        self.act_t_dump.setText(tr("btn_dump_mcu"))
        self.act_t_disasm.setText(tr("btn_disasm_verify"))
        self.act_t_reasm.setText(tr("btn_reasm_verify"))
        self.act_t_ai.setText(tr("btn_ai_reconstruct"))
        self.act_t_compile.setText(tr("btn_compile_cpp"))
        self.act_t_verify_io.setText(tr("btn_verify_io"))
        self.act_t_settings.setText(tr("btn_settings"))

        self.lbl_tab_asm.setText(tr("tab_asm"))
        self.chk_overlay.setText(tr("btn_overlay_annotations"))
        self.lbl_tab_cpp.setText(f"  {tr('tab_cpp')}")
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

    def apply_theme(self):
        theme_name = normalize_theme_name(str(config.get("theme", "dark")))
        self.setStyleSheet(get_theme_stylesheet(theme_name))
        self.asm_editor.apply_theme(theme_name)
        self.cpp_editor.apply_theme(theme_name)
        self.asm_highlighter.set_theme(theme_name)
        self.cpp_highlighter.set_theme(theme_name)
        self.ai_dock.apply_theme(theme_name)
        self.dock_terminal.apply_theme(theme_name)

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
                    self._set_mcu_selector(def_mcu)
                    self._select_backend()

            self._update_backend_status_label()
            self.dock_terminal.set_default_baudrate(int(config.get("default_baudrate", 115200)))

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
            self.current_project_dir = self.pm.create_project(name, mcu)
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
        )
        if not dlg.exec():
            return

        params = dlg.get_params()
        fd, raw_tmp = tempfile.mkstemp(prefix="mcu_dump_", suffix=".hex")
        os.close(fd)
        Path(raw_tmp).unlink(missing_ok=True)

        self._start_worker(
            "dump_mcu",
            tr("status_dump_progress"),
            hardware=self.hardware,
            temp_output=raw_tmp,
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

    def action_run_agent(self, goal: str, read_only: bool = False):
        raw_asm = self._get_raw_asm()
        if not raw_asm.strip() and not self.analysis_db.functions:
            QMessageBox.warning(self, "Внимание", "Сначала дизассемблируйте прошивку или откройте проект с ASM.")
            return

        # Передаём в фоновый поток изолированную копию AnalysisDB (исключаем гонки данных)
        working_db = AnalysisDB.from_dict(self.analysis_db.to_dict())
        agent = self._build_firmware_agent()
        mode_tag = "RO" if read_only else "RW[ai]"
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
            self.analysis_db.promote_symbol(symbol_key, from_layer="ai", to_layer="user")
        except KeyError as exc:
            QMessageBox.information(self, "Подтверждение", str(exc))
            return
        self._persist_analysis_db()
        self._refresh_analysis_views()
        self.statusBar().showMessage(f"Символ {symbol_key} подтверждён в слой user.")

    def action_compile_cpp(self):
        code = self.cpp_editor.toPlainText()
        if not code.strip():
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
            if run_res.success and not run_res.read_only and res.get("db_dict"):
                self.analysis_db = AnalysisDB.from_dict(res["db_dict"])
                self._persist_analysis_db()
                self._refresh_analysis_views()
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
                self.statusBar().showMessage("C++ успешно скомпилирован!")
                QMessageBox.information(self, "Build OK", "Реконструированный C++ успешно собран в .HEX!")
            else:
                self.statusBar().showMessage("Ошибка компиляции C++.")
                QMessageBox.critical(self, "Build Error", f"Ошибка компиляции:\n{res.get('error')}")

        elif w_type == "dump_mcu":
            tmp_path = Path(res["temp_output"]) if res.get("temp_output") else None
            dump_res = res.get("dump") or {}
            sec_res = res.get("security")
            try:
                if dump_res.get("success") and tmp_path and tmp_path.is_file():
                    saved_path, sha256 = self.pm.save_original_firmware(tmp_path)
                    self.current_mcu = str(res.get("mcu_type", self.current_mcu))
                    self._set_mcu_selector(self.current_mcu)
                    self.analysis_db.firmware_sha256 = sha256
                    self._persist_analysis_db()
                    self.disasm_meta = None
                    lines = [f"{tr('msg_backup_ok')}\n{sha256}", f"Файл: {saved_path.name}"]
                    if isinstance(sec_res, dict) and sec_res.get("success"):
                        sinfo = sec_res.get("security_info") or {}
                        lines.append(f"Lock-биты: {sinfo.get('raw_value')} — {sinfo.get('description')}")
                        fuses = sec_res.get("fuses") or {}
                        if fuses:
                            fuse_str = ", ".join(f"{k}={v}" for k, v in fuses.items())
                            lines.append(f"Fuse-биты: {fuse_str}")
                        for w in sec_res.get("warnings") or []:
                            lines.append(f"⚠ {w}")
                    elif isinstance(sec_res, dict) and sec_res.get("error"):
                        lines.append(f"⚠ Lock/Fuse: {sec_res['error']}")
                    self.statusBar().showMessage(f"Дамп считан и заблокирован: {saved_path.name}")
                    QMessageBox.information(self, "Dump OK", "\n\n".join(lines))
                else:
                    err = str(dump_res.get("error", "Не удалось считать Flash."))
                    if isinstance(sec_res, dict) and sec_res.get("success"):
                        sinfo = sec_res.get("security_info") or {}
                        if sinfo.get("is_read_protected"):
                            err += f"\n\nLock-биты: {sinfo.get('description')}"
                        for w in sec_res.get("warnings") or []:
                            err += f"\n⚠ {w}"
                    self.statusBar().showMessage("Ошибка чтения прошивки с платы.")
                    QMessageBox.critical(self, "Ошибка чтения МК", err)
            except Exception as exc:
                QMessageBox.critical(self, "Ошибка сохранения дампа", str(exc))
            finally:
                if tmp_path is not None:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass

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
                self.statusBar().showMessage("AI Реконструкция завершена!")
            else:
                err = str(res.get("error", "Ошибка AI-реконструкции."))
                self.statusBar().showMessage(f"Ошибка AI: {err}")
                QMessageBox.warning(self, "Ошибка AI-реконструкции", err)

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

        if self.worker is not None and self.worker.isRunning():
            self.worker.request_cancel()
            if not self.worker.wait(2000):
                self.worker.terminate()
                self.worker.wait(500)

        super().closeEvent(event)
