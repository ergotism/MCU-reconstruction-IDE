# gui/widgets/settings_dialog.py
import sys
from pathlib import Path

# Автопоиск корня проекта
_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent

from PySide6.QtWidgets import (
    QComboBox, QDialog, QFileDialog, QFormLayout,
    QHBoxLayout, QLineEdit, QPushButton, QTabWidget,
    QVBoxLayout, QWidget
)
from core.config_manager import config


class SettingsDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Настройки / Settings")
        self.resize(600, 420)

        main_lay = QVBoxLayout(self)
        tabs = QTabWidget()

        # Вкладка 1: AI (Нейросети)
        ai_tab = QWidget()
        ai_lay = QFormLayout(ai_tab)

        self.ai_prov_combo = QComboBox()
        self.ai_prov_combo.addItems(["openai", "anthropic", "deepseek", "ollama"])
        self.ai_prov_combo.setCurrentText(config.get("ai_provider", "openai"))
        ai_lay.addRow("AI Provider:", self.ai_prov_combo)

        self.ai_model_input = QLineEdit(config.get("ai_model", "gpt-4o-mini"))
        ai_lay.addRow("Model Name:", self.ai_model_input)

        self.openai_key = QLineEdit(config.get("openai_api_key", ""))
        self.openai_key.setEchoMode(QLineEdit.Password)
        ai_lay.addRow("OpenAI API Key:", self.openai_key)

        self.anthropic_key = QLineEdit(config.get("anthropic_api_key", ""))
        self.anthropic_key.setEchoMode(QLineEdit.Password)
        ai_lay.addRow("Anthropic API Key:", self.anthropic_key)

        self.deepseek_key = QLineEdit(config.get("deepseek_api_key", ""))
        self.deepseek_key.setEchoMode(QLineEdit.Password)
        ai_lay.addRow("DeepSeek API Key:", self.deepseek_key)

        self.api_base_input = QLineEdit(config.get("custom_api_base", ""))
        self.api_base_input.setPlaceholderText("http://localhost:11434 (для Ollama / локальных)")
        ai_lay.addRow("Custom API Base:", self.api_base_input)
        tabs.addTab(ai_tab, "AI & LLM")

        # Вкладка 2: Тулчейн и пути
        tools_tab = QWidget()
        tools_lay = QFormLayout(tools_tab)

        self.toolchain_dir = QLineEdit(config.get("custom_toolchain_dir", ""))
        btn_browse_tc = QPushButton("Обзор...")
        btn_browse_tc.clicked.connect(lambda: self._browse_dir(self.toolchain_dir))
        h1 = QHBoxLayout()
        h1.addWidget(self.toolchain_dir)
        h1.addWidget(btn_browse_tc)
        tools_lay.addRow("AVR Binutils / GCC bin:", h1)

        tabs.addTab(tools_tab, "Тулчейн (Compilers)")

        # Вкладка 3: Интерфейс и язык
        ui_tab = QWidget()
        ui_lay = QFormLayout(ui_tab)

        self.lang_combo = QComboBox()
        self.lang_combo.addItem("Русский (Russian)", "ru")
        self.lang_combo.addItem("English", "en")
        idx = 0 if config.get("language") == "ru" else 1
        self.lang_combo.setCurrentIndex(idx)
        ui_lay.addRow("Язык / Language:", self.lang_combo)

        self.theme_combo = QComboBox()
        self.theme_combo.addItem("One Dark (По умолчанию)", "one_dark")
        self.theme_combo.addItem("Cyberpunk Matrix (Неон)", "matrix")
        self.theme_combo.addItem("Clean Light (Светлая)", "light")
        self.theme_combo.setCurrentText(config.get("theme", "one_dark"))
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

    def save_and_close(self):
        config.set("ai_provider", self.ai_prov_combo.currentText())
        config.set("ai_model", self.ai_model_input.text().strip())
        config.set("openai_api_key", self.openai_key.text().strip())
        config.set("anthropic_api_key", self.anthropic_key.text().strip())
        config.set("deepseek_api_key", self.deepseek_key.text().strip())
        config.set("custom_api_base", self.api_base_input.text().strip())
        config.set("custom_toolchain_dir", self.toolchain_dir.text().strip())
        config.set("language", self.lang_combo.currentData())
        config.set("theme", self.theme_combo.currentData())
        self.accept()