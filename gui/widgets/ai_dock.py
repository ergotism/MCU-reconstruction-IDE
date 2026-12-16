# gui/widgets/ai_dock.py
import sys
from pathlib import Path
from typing import Any

_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent

from PySide6.QtWidgets import (
    QGroupBox, QLabel, QListWidget, QListWidgetItem,
    QProgressBar, QTextEdit, QVBoxLayout, QWidget,
)
from core.i18n import tr
from gui.theme_manager import get_editor_palette


class AIDockWidget(QWidget):
    def __init__(self, parent=None, theme_name: str = "dark"):
        super().__init__(parent)
        self._pal = get_editor_palette(theme_name)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)

        # 1. Верификация №1 (Ассемблер Бит-в-Бит)
        self.v1_group = QGroupBox(tr("v1_title"))
        v1_lay = QVBoxLayout(self.v1_group)
        self.v1_status = QLabel("Status: Not Verified")
        self.v1_status.setStyleSheet(f"font-weight: bold; color: {self._pal['text_muted']};")
        self.v1_sha = QLabel("Canonical SHA-256: ---")
        self.v1_sha.setStyleSheet(f"font-size: 10px; color: {self._pal['text_muted']};")
        v1_lay.addWidget(self.v1_status)
        v1_lay.addWidget(self.v1_sha)
        layout.addWidget(self.v1_group)

        # 2. Верификация №2 (Поведение I/O Matching)
        self.v2_group = QGroupBox(tr("v2_title"))
        v2_lay = QVBoxLayout(self.v2_group)
        self.v2_status = QLabel("Status: Not Verified")
        self.v2_status.setStyleSheet(f"font-weight: bold; color: {self._pal['text_muted']};")
        self.v2_status.setWordWrap(True)
        self.v2_bar = QProgressBar()
        self.v2_bar.setRange(0, 100)
        self.v2_bar.setValue(0)
        v2_lay.addWidget(self.v2_status)
        v2_lay.addWidget(self.v2_bar)
        layout.addWidget(self.v2_group)

        # 3. Список найденных багов и уязвимостей
        self.bugs_group = QGroupBox(tr("bugs_title"))
        bugs_lay = QVBoxLayout(self.bugs_group)
        self.bugs_list = QListWidget()
        bugs_lay.addWidget(self.bugs_list)
        layout.addWidget(self.bugs_group)

        # 4. Лог AI рассуждений и сводка аннотаций (строго plain text!)
        self.notes_group = QGroupBox(tr("notes_title"))
        notes_lay = QVBoxLayout(self.notes_group)
        self.ai_notes = QTextEdit()
        self.ai_notes.setReadOnly(True)
        notes_lay.addWidget(self.ai_notes)
        layout.addWidget(self.notes_group)

        self.apply_theme(theme_name)

    def apply_theme(self, theme_name: str = "dark") -> None:
        self._pal = get_editor_palette(theme_name)
        self.bugs_list.setStyleSheet(
            f"QListWidget {{ background-color: {self._pal['editor_bg']}; color: {self._pal['bug_fg']}; }}"
        )
        self.ai_notes.setStyleSheet("")
        self.v1_sha.setStyleSheet(f"font-size: 10px; color: {self._pal['text_muted']};")

    def retranslate_ui(self) -> None:
        self.v1_group.setTitle(tr("v1_title"))
        self.v2_group.setTitle(tr("v2_title"))
        self.bugs_group.setTitle(tr("bugs_title"))
        self.notes_group.setTitle(tr("notes_title"))

    def set_v1_status(self, is_exact: bool, match_pct: float, sha256_val: str):
        pct = max(0.0, min(100.0, float(match_pct)))
        if is_exact:
            self.v1_status.setText(f"Status: EXACT MATCH ({pct:.2f}%)")
            self.v1_status.setStyleSheet(f"font-weight: bold; color: {self._pal['term_ok']};")
        else:
            self.v1_status.setText(f"Status: MISMATCH ({pct:.2f}%)")
            self.v1_status.setStyleSheet(f"font-weight: bold; color: {self._pal['term_err']};")
        sha_str = str(sha256_val or "")
        self.v1_sha.setText(f"SHA-256: {sha_str[:16]}..." if sha_str else "SHA-256: ---")

    def set_v2_status(
        self,
        is_match: bool,
        match_pct: float,
        *,
        is_mock: bool = False,
        inconclusive: bool = False,
        reason: str = "",
    ):
        pct = max(0.0, min(100.0, float(match_pct)))
        self.v2_bar.setValue(int(pct))
        if is_mock:
            self.v2_status.setText("Status: NOT VERIFIED (simavr не установлен)")
            self.v2_status.setStyleSheet(f"font-weight: bold; color: {self._pal['text_muted']};")
        elif is_match:
            self.v2_status.setText("Status: 100% I/O EQUIVALENCE")
            self.v2_status.setStyleSheet(f"font-weight: bold; color: {self._pal['term_ok']};")
        elif inconclusive:
            self.v2_status.setText("Status: INCONCLUSIVE (нет данных I/O)")
            self.v2_status.setStyleSheet(f"font-weight: bold; color: {self._pal['hl_mnemonic']};")
        else:
            self.v2_status.setText(f"Status: DIFF DETECTED ({pct:.1f}%)")
            self.v2_status.setStyleSheet(f"font-weight: bold; color: {self._pal['term_err']};")
        self.v2_status.setToolTip(str(reason or ""))

    def set_bugs(self, bugs: list[Any]):
        self.bugs_list.clear()
        if not bugs:
            self.bugs_list.addItem(QListWidgetItem("No critical security bugs detected."))
            return
        for b in bugs:
            if isinstance(b, dict):
                sev = str(b.get("severity", "INFO"))
                addr = str(b.get("line_or_address", ""))
                desc = str(b.get("description", ""))
                text = f"[{sev}] @ {addr}: {desc}" if addr else f"[{sev}]: {desc}"
            else:
                text = f"[INFO]: {b}"
            self.bugs_list.addItem(QListWidgetItem(text))

    def set_notes(self, notes: str):
        # Используем setPlainText вместо setText, чтобы исключить HTML/rich-text инъекцию от LLM
        self.ai_notes.setPlainText(str(notes or ""))
