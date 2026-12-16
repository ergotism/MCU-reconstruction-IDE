# gui/widgets/settings_dialog.py
import sys
from pathlib import Path

_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent

from PySide6.QtGui import QIntValidator
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout,
    QHBoxLayout, QLineEdit, QMessageBox, QPushButton, QSpinBox,
    QTabWidget, QVBoxLayout, QWidget,
)
from core.config_manager import config
from core.mcu_profiles import MAX_BAUDRATE, MCU_PROFILES, MIN_BAUDRATE, STANDARD_BAUDRATES
from gui.theme_manager import THEMES, normalize_theme_name

BAUDRATES = list(STANDARD_BAUDRATES)


class SettingsDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Настройки / Settings")
        self.resize(640, 480)

        main_lay = QVBoxLayout(self)
        tabs = QTabWidget()

        # Вкладка 1: AI (Нейросети)
        ai_tab = QWidget()
        ai_lay = QFormLayout(ai_tab)

        self.local_only_chk = QCheckBox(
            "Только локально (блокировать отправку прошивок во внешние API)"
        )
        self.local_only_chk.setChecked(bool(config.get("local_only", False)))
        ai_lay.addRow("Приватность:", self.local_only_chk)

        self.ai_prov_combo = QComboBox()
        self.ai_prov_combo.addItems(["openai", "anthropic", "deepseek", "ollama"])
        self.ai_prov_combo.setCurrentText(str(config.get("ai_provider", "openai")))
        ai_lay.addRow("AI Provider:", self.ai_prov_combo)

        self.ai_model_input = QLineEdit(str(config.get("ai_model", "gpt-4o-mini")))
        ai_lay.addRow("Model Name:", self.ai_model_input)

        self.openai_key = QLineEdit(str(config.get("openai_api_key", "")))
        self.openai_key.setEchoMode(QLineEdit.EchoMode.Password)
        ai_lay.addRow("OpenAI API Key:", self.openai_key)

        self.anthropic_key = QLineEdit(str(config.get("anthropic_api_key", "")))
        self.anthropic_key.setEchoMode(QLineEdit.EchoMode.Password)
        ai_lay.addRow("Anthropic API Key:", self.anthropic_key)

        self.deepseek_key = QLineEdit(str(config.get("deepseek_api_key", "")))
        self.deepseek_key.setEchoMode(QLineEdit.EchoMode.Password)
        ai_lay.addRow("DeepSeek API Key:", self.deepseek_key)

        self.api_base_input = QLineEdit(str(config.get("custom_api_base", "")))
        self.api_base_input.setPlaceholderText(
            "http://localhost:11434 (для Ollama / локального сервера; для облака — HTTPS)"
        )
        ai_lay.addRow("Custom API Base:", self.api_base_input)

        self.agent_mode_combo = QComboBox()
        self.agent_mode_combo.addItem("Auto (native + JSON fallback)", "auto")
        self.agent_mode_combo.addItem("Native tool calling (tools=)", "native_tools")
        self.agent_mode_combo.addItem("JSON loop (локальные модели)", "json_loop")
        am_idx = self.agent_mode_combo.findData(str(config.get("agent_mode", "auto")))
        self.agent_mode_combo.setCurrentIndex(am_idx if am_idx >= 0 else 0)
        ai_lay.addRow("Режим AI-агента:", self.agent_mode_combo)

        self.agent_steps_spin = QSpinBox()
        self.agent_steps_spin.setRange(1, 50)
        self.agent_steps_spin.setValue(int(config.get("agent_max_steps", 12)))
        ai_lay.addRow("Макс. шагов агента:", self.agent_steps_spin)

        self.agent_review_chk = QCheckBox("Открывать ревью (Было → Стало) перед применением правок")
        self.agent_review_chk.setChecked(bool(config.get("agent_review_before_apply", True)))
        ai_lay.addRow("Ревью агента:", self.agent_review_chk)

        self.git_auto_commit_chk = QCheckBox("Авто-коммит в Git проекта (если Git включён в проекте)")
        self.git_auto_commit_chk.setChecked(bool(config.get("git_auto_commit", True)))
        ai_lay.addRow("Git проекта:", self.git_auto_commit_chk)
        tabs.addTab(ai_tab, "AI & LLM")

        # Вкладка 2: Тулчейн и пути
        tools_tab = QWidget()
        tools_lay = QFormLayout(tools_tab)

        self.toolchain_dir = QLineEdit(str(config.get("custom_toolchain_dir", "")))
        btn_browse_tc = QPushButton("Обзор...")
        btn_browse_tc.clicked.connect(lambda: self._browse_dir(self.toolchain_dir))
        h1 = QHBoxLayout()
        h1.addWidget(self.toolchain_dir)
        h1.addWidget(btn_browse_tc)
        tools_lay.addRow("AVR Binutils / GCC bin:", h1)

        self.avrdude_path = QLineEdit(str(config.get("custom_avrdude_path", "")))
        self.avrdude_path.setPlaceholderText("Автопоиск, если пусто")
        btn_browse_avrdude = QPushButton("Обзор...")
        btn_browse_avrdude.clicked.connect(lambda: self._browse_file(self.avrdude_path, "avrdude"))
        h2 = QHBoxLayout()
        h2.addWidget(self.avrdude_path)
        h2.addWidget(btn_browse_avrdude)
        tools_lay.addRow("Путь к avrdude:", h2)

        self.simavr_path = QLineEdit(str(config.get("custom_simavr_path", "")))
        self.simavr_path.setPlaceholderText("Автопоиск, если пусто")
        btn_browse_simavr = QPushButton("Обзор...")
        btn_browse_simavr.clicked.connect(lambda: self._browse_file(self.simavr_path, "simavr"))
        h3 = QHBoxLayout()
        h3.addWidget(self.simavr_path)
        h3.addWidget(btn_browse_simavr)
        tools_lay.addRow("Путь к simavr:", h3)

        self.arm_toolchain_dir = QLineEdit(str(config.get("custom_arm_toolchain_dir", "")))
        self.arm_toolchain_dir.setPlaceholderText("arm-none-eabi / riscv / powerpc / tricore bin")
        btn_browse_arm = QPushButton("Обзор...")
        btn_browse_arm.clicked.connect(lambda: self._browse_dir(self.arm_toolchain_dir))
        h4 = QHBoxLayout()
        h4.addWidget(self.arm_toolchain_dir)
        h4.addWidget(btn_browse_arm)
        tools_lay.addRow("Кросс-тулчейн (ARM/RV/ECU):", h4)

        self.rizin_path = QLineEdit(str(config.get("custom_rizin_path", "")))
        self.rizin_path.setPlaceholderText("Автопоиск rizin / r2, если пусто")
        btn_browse_rz = QPushButton("Обзор...")
        btn_browse_rz.clicked.connect(lambda: self._browse_file(self.rizin_path, "rizin"))
        h5 = QHBoxLayout()
        h5.addWidget(self.rizin_path)
        h5.addWidget(btn_browse_rz)
        tools_lay.addRow("Путь к Rizin / r2:", h5)

        self.ghidra_dir = QLineEdit(str(config.get("custom_ghidra_dir", "")))
        self.ghidra_dir.setPlaceholderText("Каталог Ghidra (или GHIDRA_INSTALL_DIR)")
        btn_browse_gh = QPushButton("Обзор...")
        btn_browse_gh.clicked.connect(lambda: self._browse_dir(self.ghidra_dir))
        h6 = QHBoxLayout()
        h6.addWidget(self.ghidra_dir)
        h6.addWidget(btn_browse_gh)
        tools_lay.addRow("Каталог Ghidra:", h6)

        self.backend_combo = QComboBox()
        for bid, label in (
            ("auto", "Автовыбор по профилю МК"),
            ("avr", "AVR GNU Binutils (round-trip)"),
            ("objdump", "GNU objdump (ARM / RISC-V / PPC / TriCore)"),
            ("capstone", "Capstone (in-process, optional)"),
            ("rizin", "Rizin / Radare2 CLI"),
            ("ghidra", "Ghidra Headless"),
        ):
            self.backend_combo.addItem(label, bid)
        be_idx = self.backend_combo.findData(str(config.get("preferred_backend", "auto")))
        self.backend_combo.setCurrentIndex(be_idx if be_idx >= 0 else 0)
        tools_lay.addRow("Бэкенд анализа:", self.backend_combo)

        self.mcu_combo = QComboBox()
        for key, prof in MCU_PROFILES.items():
            self.mcu_combo.addItem(f"{prof.get('name', key)} [{key}]", key)
        mcu_idx = self.mcu_combo.findData(config.get("default_mcu", "atmega328p"))
        self.mcu_combo.setCurrentIndex(mcu_idx if mcu_idx >= 0 else 0)
        tools_lay.addRow("MCU по умолчанию:", self.mcu_combo)

        self.baud_combo = QComboBox()
        self.baud_combo.setEditable(True)
        self.baud_combo.setValidator(QIntValidator(MIN_BAUDRATE, MAX_BAUDRATE, self.baud_combo))
        self.baud_combo.setToolTip(f"Скорость UART ({MIN_BAUDRATE}..{MAX_BAUDRATE} бод)")
        for b in BAUDRATES:
            self.baud_combo.addItem(str(b), b)
        saved_baud = int(config.get("default_baudrate", 115200))
        baud_idx = self.baud_combo.findData(saved_baud)
        if baud_idx >= 0:
            self.baud_combo.setCurrentIndex(baud_idx)
        else:
            self.baud_combo.setEditText(str(saved_baud))
        tools_lay.addRow("Baudrate по умолчанию:", self.baud_combo)

        tabs.addTab(tools_tab, "Тулчейн и железо")

        # Вкладка 3: Интерфейс и язык
        ui_tab = QWidget()
        ui_lay = QFormLayout(ui_tab)

        self.lang_combo = QComboBox()
        self.lang_combo.addItem("Русский (Russian)", "ru")
        self.lang_combo.addItem("English", "en")
        lang_idx = self.lang_combo.findData(config.get("language", "ru"))
        self.lang_combo.setCurrentIndex(lang_idx if lang_idx >= 0 else 0)
        ui_lay.addRow("Язык / Language:", self.lang_combo)

        self.theme_combo = QComboBox()
        for theme_key, theme_label in THEMES.items():
            self.theme_combo.addItem(theme_label, theme_key)
        saved_theme = normalize_theme_name(str(config.get("theme", "dark")))
        theme_idx = self.theme_combo.findData(saved_theme)
        self.theme_combo.setCurrentIndex(theme_idx if theme_idx >= 0 else 0)
        ui_lay.addRow("Тема оформления:", self.theme_combo)

        tabs.addTab(ui_tab, "Интерфейс")
        main_lay.addWidget(tabs)

        # Кнопки сохранения
        btn_box = QHBoxLayout()
        save_btn = QPushButton("Сохранить")
        save_btn.clicked.connect(self.save_and_close)
        cancel_btn = QPushButton("Отмена")
        cancel_btn.clicked.connect(self.reject)
        btn_box.addStretch()
        btn_box.addWidget(save_btn)
        btn_box.addWidget(cancel_btn)
        main_lay.addLayout(btn_box)

    def _browse_dir(self, line_edit: QLineEdit):
        d = QFileDialog.getExistingDirectory(self, "Выберите папку")
        if d:
            line_edit.setText(d)

    def _browse_file(self, line_edit: QLineEdit, tool_label: str):
        file_filter = "Executable (*.exe);;All (*.*)" if sys.platform == "win32" else "All (*)"
        f, _ = QFileDialog.getOpenFileName(self, f"Выберите исполняемый файл {tool_label}", "", file_filter)
        if f:
            line_edit.setText(f)

    def _selected_baudrate(self) -> int:
        raw = self.baud_combo.currentText().strip()
        try:
            val = int(raw)
        except ValueError:
            data = self.baud_combo.currentData()
            val = int(data) if data is not None else 115200
        return max(MIN_BAUDRATE, min(MAX_BAUDRATE, val))

    def save_and_close(self):
        ok = config.update({
            "local_only": self.local_only_chk.isChecked(),
            "ai_provider": self.ai_prov_combo.currentText(),
            "ai_model": self.ai_model_input.text().strip(),
            "openai_api_key": self.openai_key.text().strip(),
            "anthropic_api_key": self.anthropic_key.text().strip(),
            "deepseek_api_key": self.deepseek_key.text().strip(),
            "custom_api_base": self.api_base_input.text().strip(),
            "agent_mode": self.agent_mode_combo.currentData(),
            "agent_max_steps": int(self.agent_steps_spin.value()),
            "agent_review_before_apply": self.agent_review_chk.isChecked(),
            "git_auto_commit": self.git_auto_commit_chk.isChecked(),
            "custom_toolchain_dir": self.toolchain_dir.text().strip(),
            "custom_avrdude_path": self.avrdude_path.text().strip(),
            "custom_simavr_path": self.simavr_path.text().strip(),
            "custom_arm_toolchain_dir": self.arm_toolchain_dir.text().strip(),
            "custom_rizin_path": self.rizin_path.text().strip(),
            "custom_ghidra_dir": self.ghidra_dir.text().strip(),
            "preferred_backend": self.backend_combo.currentData(),
            "default_mcu": self.mcu_combo.currentData(),
            "default_baudrate": self._selected_baudrate(),
            "language": self.lang_combo.currentData(),
            "theme": self.theme_combo.currentData(),
        })
        if not ok:
            QMessageBox.warning(
                self,
                "Ошибка сохранения",
                f"Не удалось записать файл настроек:\n{config.config_path}",
            )
            return
        self.accept()
