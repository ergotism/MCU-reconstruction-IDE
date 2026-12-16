# gui/main_window.py
import sys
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
from PySide6.QtWidgets import (
    QDockWidget, QFileDialog, QInputDialog, QLabel, QMainWindow,
    QMessageBox, QPushButton, QSplitter, QToolBar, QVBoxLayout, QWidget,
)

from core.ai.ai_orchestrator import AIOrchestrator
from core.backends.avr_backend import AVRBackend
from core.behavioral_verifier import BehavioralVerifier
from core.config_manager import config
from core.cpp_compiler import CppCompiler
from core.emulator.emulator_engine import EmulatorEngine
from core.i18n import tr
from core.project_manager import ProjectManager
from core.toolchain_finder import ToolchainFinder, ToolchainPaths

from gui.highlighters import AsmHighlighter, CppHighlighter
from gui.icons import create_app_icon
from gui.theme_manager import get_theme_stylesheet
from gui.widgets.ai_dock import AIDockWidget
from gui.widgets.code_editor import CodeEditor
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
                self.result_ready.emit({"type": "disasm_verify", "result": res})

            elif self.action_name == "ai_reconstruct":
                orchestrator = self.kwargs["orchestrator"]
                res = orchestrator.full_ai_pipeline(
                    self.kwargs["disasm_meta"],
                    self.kwargs.get("mcu_type", "atmega328p"),
                )
                self.result_ready.emit({"type": "ai_reconstruct", "result": res})

            elif self.action_name == "verify_io":
                verifier = self.kwargs["verifier"]
                res = verifier.verify_io_equivalence(
                    self.kwargs["orig_hex"],
                    self.kwargs["rec_hex"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                )
                self.result_ready.emit({"type": "verify_io", "result": res})

        except Exception as e:
            self.error.emit(str(e))


class MainWindow(QMainWindow):
    def __init__(self, toolchain: ToolchainPaths | None = None, workspace_dir: str | Path | None = None):
        super().__init__()
        self.setWindowTitle(tr("app_title"))
        self.setWindowIcon(create_app_icon(128))
        self.resize(1350, 850)

        ws = Path(workspace_dir) if workspace_dir is not None else (ROOT_DIR / "workspace")
        self.pm = ProjectManager(workspace_dir=ws)

        self.toolchain = toolchain or ToolchainFinder.find_all_tools(
            config.get("custom_toolchain_dir") or None
        )
        self._init_services()

        self.current_project_dir: Path | None = None
        self.current_mcu: str = str(config.get("default_mcu", "atmega328p"))
        self.disasm_meta: dict | None = None
        self.worker: PipelineWorker | None = None
        self._pipeline_actions: list = []

        self._init_menu()
        self._init_ui()
        self.apply_theme()

    def _init_services(self) -> None:
        custom_dir = config.get("custom_toolchain_dir") or None
        self.backend = AVRBackend(toolchain=self.toolchain)
        self.compiler = CppCompiler(custom_bin_dir=custom_dir)
        self.verifier = BehavioralVerifier(EmulatorEngine(toolchain=self.toolchain))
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

    def _init_menu(self):
        menu = self.menuBar()

        file_menu = menu.addMenu(tr("menu_file"))
        file_menu.addAction(tr("btn_new_project"), self.action_new_project)
        file_menu.addAction(tr("btn_open_project"), self.action_open_project)
        file_menu.addAction(tr("btn_open_hex"), self.action_open_hex)
        file_menu.addSeparator()
        file_menu.addAction("Выход / Exit", self.close)

        tools_menu = menu.addMenu(tr("menu_tools"))
        self._pipeline_actions.extend([
            tools_menu.addAction(tr("btn_disasm_verify"), self.action_disasm_verify),
            tools_menu.addAction(tr("btn_ai_reconstruct"), self.action_ai_reconstruct),
            tools_menu.addAction(tr("btn_compile_cpp"), self.action_compile_cpp),
            tools_menu.addAction(tr("btn_verify_io"), self.action_verify_io),
        ])

        menu.addAction(tr("menu_settings"), self.open_settings)
        menu.addAction(tr("menu_help"), self.open_help)

    def _init_ui(self):
        splitter = QSplitter(Qt.Orientation.Horizontal)

        asm_container = QWidget()
        asm_lay = QVBoxLayout(asm_container)
        asm_lay.setContentsMargins(0, 0, 0, 0)
        asm_lay.addWidget(QLabel(f"  {tr('tab_asm')}"))
        self.asm_editor = CodeEditor()
        self.asm_highlighter = AsmHighlighter(self.asm_editor.document())
        asm_lay.addWidget(self.asm_editor)
        splitter.addWidget(asm_container)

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

        self.dock_terminal = SerialDockWidget(self)
        self.dock_terminal.setWindowTitle(tr("dock_terminal"))
        self.dock_terminal.setObjectName("dock_terminal")
        self.serial_dock = self.dock_terminal
        self.addDockWidget(Qt.DockWidgetArea.BottomDockWidgetArea, self.dock_terminal)

        self.ai_dock = AIDockWidget(self)
        self.dock_ai = QDockWidget(tr("dock_ai"), self)
        self.dock_ai.setWidget(self.ai_dock)
        self.dock_ai.setObjectName("dock_ai")
        self.addDockWidget(Qt.DockWidgetArea.RightDockWidgetArea, self.dock_ai)

        toolbar = QToolBar("Main Toolbar")
        self.addToolBar(toolbar)

        toolbar.addAction(tr("btn_new_project"), self.action_new_project)
        toolbar.addAction(tr("btn_open_project"), self.action_open_project)
        toolbar.addAction(tr("btn_open_hex"), self.action_open_hex)
        toolbar.addSeparator()
        self._pipeline_actions.extend([
            toolbar.addAction(tr("btn_disasm_verify"), self.action_disasm_verify),
            toolbar.addAction(tr("btn_ai_reconstruct"), self.action_ai_reconstruct),
            toolbar.addAction(tr("btn_compile_cpp"), self.action_compile_cpp),
            toolbar.addAction(tr("btn_verify_io"), self.action_verify_io),
        ])
        toolbar.addSeparator()
        toolbar.addAction(tr("btn_settings"), self.open_settings)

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

        self.dock_terminal.visibilityChanged.connect(self.btn_toggle_terminal.setChecked)
        self.dock_ai.visibilityChanged.connect(self.btn_toggle_ai.setChecked)

        self.statusBar().showMessage(tr("status_ready"))

    def _set_pipeline_enabled(self, enabled: bool) -> None:
        for act in self._pipeline_actions:
            act.setEnabled(enabled)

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
        theme_name = str(config.get("theme", "dark"))
        self.setStyleSheet(get_theme_stylesheet(theme_name))

    def open_settings(self):
        prev_lang = config.get("language")
        prev_tc_dir = config.get("custom_toolchain_dir")
        dlg = SettingsDialog(self)
        if dlg.exec():
            self.apply_theme()
            new_tc_dir = config.get("custom_toolchain_dir")
            if new_tc_dir != prev_tc_dir:
                self.toolchain = ToolchainFinder.find_all_tools(new_tc_dir or None)
                self._init_services()
            else:
                self.orchestrator = self._build_orchestrator()

            msg = "Настройки применены!"
            if config.get("language") != prev_lang:
                msg += "\nДля полной смены языка интерфейса перезапустите приложение."
            QMessageBox.information(self, "OK", msg)

    def open_help(self):
        dlg = HelpDialog(self)
        dlg.exec()

    def action_new_project(self):
        name, ok = QInputDialog.getText(self, tr("btn_new_project"), "Имя проекта:")
        if not ok or not name.strip():
            return
        try:
            self.current_project_dir = self.pm.create_project(name, self.current_mcu)
        except (ValueError, FileExistsError, OSError) as exc:
            QMessageBox.warning(self, "Не удалось создать проект", str(exc))
            return

        self.disasm_meta = None
        self.asm_editor.clear()
        self.cpp_editor.clear()
        self.statusBar().showMessage(f"Проект '{name.strip()}' создан.")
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
        self.current_mcu = str(meta.get("target_mcu", self.current_mcu))
        self.disasm_meta = None
        self.asm_editor.clear()
        self.cpp_editor.clear()

        if self.pm.asm_dir:
            asm_file = self.pm.asm_dir / "firmware.asm"
            if asm_file.is_file():
                self.asm_editor.setPlainText(asm_file.read_text(encoding="utf-8", errors="replace"))
        if self.pm.src_dir:
            cpp_file = self.pm.src_dir / "reconstructed.cpp"
            if cpp_file.is_file():
                self.cpp_editor.setPlainText(cpp_file.read_text(encoding="utf-8", errors="replace"))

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

        self.disasm_meta = None
        self.statusBar().showMessage(f"Файл заблокирован: {saved_path.name}")
        QMessageBox.information(self, "Backup OK", f"{tr('msg_backup_ok')}\n{sha256}")

    def action_disasm_verify(self):
        if not self.current_project_dir:
            QMessageBox.warning(self, "Внимание", "Сначала создайте проект и откройте HEX/BIN файл.")
            return

        orig_fw = self.pm.get_original_firmware_path()
        if orig_fw is None:
            QMessageBox.warning(self, "Внимание", "В проекте не найден оригинал прошивки.")
            return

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

    def action_ai_reconstruct(self):
        if not self.disasm_meta:
            QMessageBox.warning(self, "Внимание", "Сначала выполните дизассемблирование.")
            return

        self._start_worker(
            "ai_reconstruct",
            tr("status_ai_progress"),
            orchestrator=self.orchestrator,
            disasm_meta=self.disasm_meta,
            mcu_type=self.current_mcu,
        )

    def action_compile_cpp(self):
        code = self.cpp_editor.toPlainText()
        if not code.strip():
            return
        if not self.current_project_dir:
            QMessageBox.warning(self, "Внимание", "Сначала создайте или откройте проект.")
            return

        try:
            self.pm.save_reconstructed_cpp(code)
            out_hex = self.current_project_dir / "reconstructed_src" / "reconstructed.hex"
            res = self.compiler.compile_cpp(code, out_hex, self.current_mcu)
        except Exception as exc:
            QMessageBox.critical(self, "Build Error", str(exc))
            return

        if res.get("success"):
            self.statusBar().showMessage("C++ успешно скомпилирован!")
            QMessageBox.information(self, "Build OK", "Реконструированный C++ успешно собран в .HEX!")
        else:
            QMessageBox.critical(self, "Build Error", f"Ошибка компиляции:\n{res.get('error')}")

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

        if w_type == "disasm_verify":
            disasm = res.get("disassembly")
            if isinstance(disasm, dict) and "asm_text" in disasm:
                self.disasm_meta = disasm
                self.asm_editor.setPlainText(disasm["asm_text"])

            if res.get("success"):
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

        elif w_type == "ai_reconstruct":
            annotated = res.get("annotated_functions") or []
            if annotated and self.current_project_dir:
                try:
                    self.pm.save_ai_annotations(annotated)
                except Exception:
                    pass

            all_bugs = []
            for f in annotated:
                analysis = f.get("analysis", {})
                if isinstance(analysis, dict):
                    all_bugs.extend(analysis.get("vulnerabilities_and_bugs") or [])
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
            self.worker.requestInterruption()
            if not self.worker.wait(2000):
                self.worker.terminate()
                self.worker.wait(500)

        super().closeEvent(event)
