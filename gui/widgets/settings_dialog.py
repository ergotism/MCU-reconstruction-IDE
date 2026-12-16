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

from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout,
    QHBoxLayout, QLineEdit, QMessageBox, QPushButton, QTabWidget,
    QVBoxLayout, QWidget,
)
from core.config_manager import config
from gui.theme_manager import THEMES


class SettingsDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Настройки / Settings")
        self.resize(620, 460)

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

        tabs.addTab(tools_tab, "Тулчейн (Compilers)")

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
        saved_theme = str(config.get("theme", "dark"))
        if saved_theme == "one_dark":
            saved_theme = "dark"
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

    def save_and_close(self):
        ok = config.update({
            "local_only": self.local_only_chk.isChecked(),
            "ai_provider": self.ai_prov_combo.currentText(),
            "ai_model": self.ai_model_input.text().strip(),
            "openai_api_key": self.openai_key.text().strip(),
            "anthropic_api_key": self.anthropic_key.text().strip(),
            "deepseek_api_key": self.deepseek_key.text().strip(),
            "custom_api_base": self.api_base_input.text().strip(),
            "custom_toolchain_dir": self.toolchain_dir.text().strip(),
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
