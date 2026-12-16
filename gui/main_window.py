# gui/main_window.py
import sys
from pathlib import Path

_curr = Path(__file__).resolve()
for _p in [_curr] + list(_curr.parents):
    if (_p / "core").exists() and (_p / "core").is_dir():
        if str(_p) not in sys.path:
            sys.path.insert(0, str(_p))
        break

from PySide6.QtCore import QThread, Signal, Qt
from PySide6.QtWidgets import (
    QFileDialog, QInputDialog, QLabel, QMainWindow, QMessageBox,
    QSplitter, QToolBar, QVBoxLayout, QWidget, QDockWidget, QMenuBar,
    QPushButton
)

from core.config_manager import config
from core.i18n import tr
from core.project_manager import ProjectManager
from core.backends.avr_backend import AVRBackend
from core.ai.ai_orchestrator import AIOrchestrator
from core.cpp_compiler import CppCompiler
from core.behavioral_verifier import BehavioralVerifier

from gui.icons import create_app_icon
from gui.theme_manager import get_theme_stylesheet
from gui.widgets.code_editor import CodeEditor
from gui.highlighters import AsmHighlighter, CppHighlighter
from gui.widgets.serial_dock import SerialDockWidget
from gui.widgets.ai_dock import AIDockWidget
from gui.widgets.settings_dialog import SettingsDialog
from gui.widgets.help_dialog import HelpDialog


class PipelineWorker(QThread):
    progress = Signal(str)
    finished = Signal(dict)
    error = Signal(str)

    def __init__(self, action_name: str, **kwargs):
        super().__init__()
        self.action_name = action_name
        self.kwargs = kwargs

    def run(self):
        try:
            if self.action_name == "disasm_verify":
                backend = self.kwargs["backend"]
                orig_hex = self.kwargs["orig_hex"]
                asm_out = self.kwargs["asm_out"]
                reasm_hex = self.kwargs["reasm_hex"]

                self.progress.emit(tr("status_disasm_progress"))
                res = backend.round_trip_verify(orig_hex, asm_out, reasm_hex, "atmega328p")
                self.finished.emit({"type": "disasm_verify", "result": res})

            elif self.action_name == "ai_reconstruct":
                orchestrator = self.kwargs["orchestrator"]
                disasm_meta = self.kwargs["disasm_meta"]

                self.progress.emit(tr("status_ai_progress"))
                res = orchestrator.full_ai_pipeline(disasm_meta, "atmega328p")
                self.finished.emit({"type": "ai_reconstruct", "result": res})

            elif self.action_name == "verify_io":
                verifier = self.kwargs["verifier"]
                orig_hex = self.kwargs["orig_hex"]
                rec_hex = self.kwargs["rec_hex"]

                self.progress.emit(tr("status_io_progress"))
                res = verifier.verify_io_equivalence(orig_hex, rec_hex, mcu_type="atmega328p")
                self.finished.emit({"type": "verify_io", "result": res})

        except Exception as e:
            self.error.emit(str(e))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(tr("app_title"))
        self.setWindowIcon(create_app_icon(128))
        self.resize(1350, 850)

        self.pm = ProjectManager(workspace_dir="./workspace")
        self.backend = AVRBackend(custom_bin_dir=config.get("custom_toolchain_dir"))
        self.compiler = CppCompiler(custom_bin_dir=config.get("custom_toolchain_dir"))
        self.verifier = BehavioralVerifier()
        self.orchestrator = AIOrchestrator(
            api_key=config.get(f"{config.get('ai_provider')}_api_key"),
            model_name=config.get("ai_model", "gpt-4o-mini"),
            custom_api_base=config.get("custom_api_base") or None
        )

        self.current_project_dir: Path | None = None
        self.disasm_meta: dict | None = None
        self.worker: PipelineWorker | None = None

        self._init_menu()
        self._init_ui()
        self.apply_theme()

    def _init_menu(self):
        menu = self.menuBar()
        
        file_menu = menu.addMenu(tr("menu_file"))
        file_menu.addAction(tr("btn_new_project"), self.action_new_project)
        file_menu.addAction(tr("btn_open_hex"), self.action_open_hex)
        file_menu.addSeparator()
        file_menu.addAction("Выход / Exit", self.close)

        tools_menu = menu.addMenu(tr("menu_tools"))
        tools_menu.addAction(tr("btn_disasm_verify"), self.action_disasm_verify)
        tools_menu.addAction(tr("btn_ai_reconstruct"), self.action_ai_reconstruct)
        tools_menu.addAction(tr("btn_compile_cpp"), self.action_compile_cpp)
        tools_menu.addAction(tr("btn_verify_io"), self.action_verify_io)

        settings_act = menu.addAction(tr("menu_settings"), self.open_settings)
        help_act = menu.addAction(tr("menu_help"), self.open_help)

    def _init_ui(self):
        splitter = QSplitter(Qt.Horizontal)

        # Левый редактор ASM
        asm_container = QWidget()
        asm_lay = QVBoxLayout(asm_container)
        asm_lay.setContentsMargins(0, 0, 0, 0)
        asm_lay.addWidget(QLabel(f"  {tr('tab_asm')}"))
        self.asm_editor = CodeEditor()
        self.asm_highlighter = AsmHighlighter(self.asm_editor.document())
        asm_lay.addWidget(self.asm_editor)
        splitter.addWidget(asm_container)

        # Правый редактор C++
        cpp_container = QWidget()
        cpp_lay = QVBoxLayout(cpp_container)
        cpp_lay.setContentsMargins(0, 0, 0, 0)
        cpp_lay.addWidget(QLabel(f"  {tr('tab_cpp')}"))
        self.cpp_editor = CodeEditor()
        self.cpp_highlighter = CppHighlighter(self.cpp_editor.document())
        cpp_lay.addWidget(self.cpp_editor)
        splitter.addWidget(cpp_container)

        splitter.setSizes([650, 700])
        self.setCentralWidget(splitter)

        # Док-панели (без вложенной матрешки)
        self.dock_terminal = SerialDockWidget(self)
        self.dock_terminal.setWindowTitle(tr("dock_terminal"))
        self.dock_terminal.setObjectName("dock_terminal")
        self.serial_dock = self.dock_terminal
        self.addDockWidget(Qt.DockWidgetArea.BottomDockWidgetArea, self.dock_terminal)

        self.ai_dock = AIDockWidget()
        self.dock_ai = QDockWidget(tr("dock_ai"), self)
        self.dock_ai.setWidget(self.ai_dock)
        self.dock_ai.setObjectName("dock_ai")
        self.addDockWidget(Qt.DockWidgetArea.RightDockWidgetArea, self.dock_ai)

        # Панель инструментов
        toolbar = QToolBar("Main Toolbar")
        self.addToolBar(toolbar)

        toolbar.addAction(tr("btn_new_project"), self.action_new_project)
        toolbar.addAction(tr("btn_open_hex"), self.action_open_hex)
        toolbar.addSeparator()
        toolbar.addAction(tr("btn_disasm_verify"), self.action_disasm_verify)
        toolbar.addAction(tr("btn_ai_reconstruct"), self.action_ai_reconstruct)
        toolbar.addAction(tr("btn_compile_cpp"), self.action_compile_cpp)
        toolbar.addAction(tr("btn_verify_io"), self.action_verify_io)
        toolbar.addSeparator()
        toolbar.addAction(tr("btn_settings"), self.open_settings)

        # ── Кнопки-иконки для переключения доков ──────────────
        toolbar.addSeparator()

        self.btn_toggle_terminal = QPushButton("⌨")
        self.btn_toggle_terminal.setToolTip(tr("dock_terminal"))
        self.btn_toggle_terminal.setFixedSize(28, 28)
        self.btn_toggle_terminal.setCheckable(True)
        self.btn_toggle_terminal.setChecked(True)
        self.btn_toggle_terminal.setStyleSheet(
            "QPushButton { font-size: 16px; border: none; border-radius: 4px; }"
            "QPushButton:hover { background: #1E293B; }"
            "QPushButton:checked { background: #0284C7; color: white; }"
        )
        self.btn_toggle_terminal.clicked.connect(self._toggle_terminal_dock)
        toolbar.addWidget(self.btn_toggle_terminal)

        self.btn_toggle_ai = QPushButton("🧠")
        self.btn_toggle_ai.setToolTip(tr("dock_ai"))
        self.btn_toggle_ai.setFixedSize(28, 28)
        self.btn_toggle_ai.setCheckable(True)
        self.btn_toggle_ai.setChecked(True)
        self.btn_toggle_ai.setStyleSheet(
            "QPushButton { font-size: 16px; border: none; border-radius: 4px; }"
            "QPushButton:hover { background: #1E293B; }"
            "QPushButton:checked { background: #0284C7; color: white; }"
        )
        self.btn_toggle_ai.clicked.connect(self._toggle_ai_dock)
        toolbar.addWidget(self.btn_toggle_ai)

        # Синхронизация: когда док закрывают крестиком — кнопка в тулбаре обновляется
        self.dock_terminal.visibilityChanged.connect(self.btn_toggle_terminal.setChecked)
        self.dock_ai.visibilityChanged.connect(self.btn_toggle_ai.setChecked)

        self.statusBar().showMessage(tr("status_ready"))

    def apply_theme(self):
        theme_name = config.get("theme", "one_dark")
        self.setStyleSheet(get_theme_stylesheet(theme_name))

    def open_settings(self):
        dlg = SettingsDialog(self)
        if dlg.exec():
            self.apply_theme()
            self.orchestrator = AIOrchestrator(
                api_key=config.get(f"{config.get('ai_provider')}_api_key"),
                model_name=config.get("ai_model", "gpt-4o-mini"),
                custom_api_base=config.get("custom_api_base") or None
            )
            QMessageBox.information(self, "OK", "Настройки применены!")

    def open_help(self):
        dlg = HelpDialog(self)
        dlg.exec()

    def action_new_project(self):
        name, ok = QInputDialog.getText(self, tr("btn_new_project"), "Имя проекта:")
        if ok and name:
            self.current_project_dir = self.pm.create_project(name, "atmega328p")
            self.statusBar().showMessage(f"Проект '{name}' создан.")
            QMessageBox.information(self, "Готово", f"{tr('msg_proj_created')}\n{self.current_project_dir}")

    def action_open_hex(self):
        if not self.current_project_dir:
            self.action_new_project()
            if not self.current_project_dir:
                return

        file_path, _ = QFileDialog.getOpenFileName(self, tr("btn_open_hex"), "", "Intel HEX (*.hex *.ihex);;Binary (*.bin);;All (*.*)")
        if file_path:
            saved_path, sha256 = self.pm.save_original_firmware(Path(file_path))
            self.statusBar().showMessage(f"Файл заблокирован: {saved_path.name}")
            QMessageBox.information(self, "Backup OK", f"{tr('msg_backup_ok')}\n{sha256}")

    def action_disasm_verify(self):
        if not self.current_project_dir:
            QMessageBox.warning(self, "Внимание", "Сначала создайте проект и откройте HEX файл.")
            return

        hex_files = list((self.current_project_dir / "backup").glob("*.*"))
        if not hex_files:
            return

        orig_hex = hex_files[0]
        asm_out = self.current_project_dir / "disasm" / "firmware.asm"
        reasm_hex = self.current_project_dir / "disasm" / "reasm.hex"

        self.worker = PipelineWorker(
            "disasm_verify",
            backend=self.backend,
            orig_hex=orig_hex,
            asm_out=asm_out,
            reasm_hex=reasm_hex
        )
        self.worker.progress.connect(self.statusBar().showMessage)
        self.worker.finished.connect(self._on_worker_finished)
        self.worker.error.connect(self._on_worker_error)
        self.worker.start()

    def action_ai_reconstruct(self):
        if not self.disasm_meta:
            QMessageBox.warning(self, "Внимание", "Сначала выполните дизассемблирование.")
            return

        self.worker = PipelineWorker(
            "ai_reconstruct",
            orchestrator=self.orchestrator,
            disasm_meta=self.disasm_meta
        )
        self.worker.progress.connect(self.statusBar().showMessage)
        self.worker.finished.connect(self._on_worker_finished)
        self.worker.error.connect(self._on_worker_error)
        self.worker.start()

    def action_compile_cpp(self):
        code = self.cpp_editor.toPlainText()
        if not code.strip():
            return

        if not self.current_project_dir:
            return

        out_hex = self.current_project_dir / "reconstructed_src" / "reconstructed.hex"
        res = self.compiler.compile_cpp(code, out_hex, "atmega328p")
        if res["success"]:
            self.statusBar().showMessage("C++ успешно скомпилирован!")
            QMessageBox.information(self, "Build OK", "Реконструированный C++ успешно собран в .HEX!")
        else:
            QMessageBox.critical(self, "Build Error", f"Ошибка компиляции:\n{res.get('error')}")

    def action_verify_io(self):
        if not self.current_project_dir:
            return
        hex_files = list((self.current_project_dir / "backup").glob("*.*"))
        if not hex_files:
            return
        orig_hex = hex_files[0]
        rec_hex = self.current_project_dir / "reconstructed_src" / "reconstructed.hex"

        if not rec_hex.exists():
            QMessageBox.warning(self, "Внимание", "Сначала скомпилируйте C++ код.")
            return

        self.worker = PipelineWorker(
            "verify_io",
            verifier=self.verifier,
            orig_hex=orig_hex,
            rec_hex=rec_hex
        )
        self.worker.progress.connect(self.statusBar().showMessage)
        self.worker.finished.connect(self._on_worker_finished)
        self.worker.error.connect(self._on_worker_error)
        self.worker.start()

    def _on_worker_finished(self, data: dict):
        w_type = data["type"]
        res = data["result"]

        if w_type == "disasm_verify":
            if res["success"]:
                self.disasm_meta = res["disassembly"]
                self.asm_editor.setPlainText(self.disasm_meta["asm_text"])
                v = res["verification"]
                self.ai_dock.set_v1_status(v["is_exact_match"], v["match_percent_bits"], v["sha256_original"])
                self.statusBar().showMessage(tr("msg_v1_ok"))
            else:
                QMessageBox.critical(self, "Ошибка", str(res.get("error")))

        elif w_type == "ai_reconstruct":
            if res["success"]:
                cpp_res = res["reconstructed_cpp"]
                self.cpp_editor.setPlainText(cpp_res.get("c_code", ""))
                self.ai_dock.set_notes(cpp_res.get("reconstruction_notes", ""))
                
                all_bugs = []
                for f in res.get("annotated_functions", []):
                    all_bugs.extend(f.get("analysis", {}).get("vulnerabilities_and_bugs", []))
                self.ai_dock.set_bugs(all_bugs)
                self.statusBar().showMessage("AI Реконструкция завершена!")

        elif w_type == "verify_io":
            self.ai_dock.set_v2_status(res["is_io_match"], res["match_percent"])
            self.statusBar().showMessage(f"I/O Верификация: {res['match_percent']}% совпадения.")

    def _toggle_terminal_dock(self):
        """Показать / скрыть док Serial Terminal по кнопке в тулбаре."""
        if self.dock_terminal.isVisible():
            self.dock_terminal.hide()
        else:
            self.dock_terminal.show()
            self.dock_terminal.raise_()

    def _toggle_ai_dock(self):
        """Показать / скрыть док AI Assistant по кнопке в тулбаре."""
        if self.dock_ai.isVisible():
            self.dock_ai.hide()
        else:
            self.dock_ai.show()
            self.dock_ai.raise_()

    def _on_worker_error(self, err_msg: str):
        self.statusBar().showMessage(f"Ошибка: {err_msg}")
        QMessageBox.critical(self, "Ошибка исполнения", err_msg)