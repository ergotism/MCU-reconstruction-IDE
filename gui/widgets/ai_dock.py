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


class AIDockWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)

        # 1. Верификация №1 (Ассемблер Бит-в-Бит)
        v1_group = QGroupBox(tr("v1_title"))
        v1_lay = QVBoxLayout(v1_group)
        self.v1_status = QLabel("Status: Not Verified")
        self.v1_status.setStyleSheet("font-weight: bold; color: #7F848E;")
        self.v1_sha = QLabel("Canonical SHA-256: ---")
        self.v1_sha.setStyleSheet("font-size: 10px; color: #5C6370;")
        v1_lay.addWidget(self.v1_status)
        v1_lay.addWidget(self.v1_sha)
        layout.addWidget(v1_group)

        # 2. Верификация №2 (Поведение I/O Matching)
        v2_group = QGroupBox(tr("v2_title"))
        v2_lay = QVBoxLayout(v2_group)
        self.v2_status = QLabel("Status: Not Verified")
        self.v2_status.setStyleSheet("font-weight: bold; color: #7F848E;")
        self.v2_status.setWordWrap(True)
        self.v2_bar = QProgressBar()
        self.v2_bar.setRange(0, 100)
        self.v2_bar.setValue(0)
        v2_lay.addWidget(self.v2_status)
        v2_lay.addWidget(self.v2_bar)
        layout.addWidget(v2_group)

        # 3. Список найденных багов и уязвимостей
        bugs_group = QGroupBox(tr("bugs_title"))
        bugs_lay = QVBoxLayout(bugs_group)
        self.bugs_list = QListWidget()
        self.bugs_list.setStyleSheet("background-color: #1E2227; color: #E06C75;")
        bugs_lay.addWidget(self.bugs_list)
        layout.addWidget(bugs_group)

        # 4. Лог AI рассуждений и сводка аннотаций (строго plain text!)
        notes_group = QGroupBox(tr("notes_title"))
        notes_lay = QVBoxLayout(notes_group)
        self.ai_notes = QTextEdit()
        self.ai_notes.setReadOnly(True)
        self.ai_notes.setStyleSheet("background-color: #1E2227; color: #ABB2BF;")
        notes_lay.addWidget(self.ai_notes)
        layout.addWidget(notes_group)

    def set_v1_status(self, is_exact: bool, match_pct: float, sha256_val: str):
        pct = max(0.0, min(100.0, float(match_pct)))
        if is_exact:
            self.v1_status.setText(f"Status: EXACT MATCH ({pct:.2f}%)")
            self.v1_status.setStyleSheet("font-weight: bold; color: #98C379;")
        else:
            self.v1_status.setText(f"Status: MISMATCH ({pct:.2f}%)")
            self.v1_status.setStyleSheet("font-weight: bold; color: #E06C75;")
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
            self.v2_status.setStyleSheet("font-weight: bold; color: #7F848E;")
        elif is_match:
            self.v2_status.setText("Status: 100% I/O EQUIVALENCE")
            self.v2_status.setStyleSheet("font-weight: bold; color: #98C379;")
        elif inconclusive:
            self.v2_status.setText("Status: INCONCLUSIVE (нет данных I/O)")
            self.v2_status.setStyleSheet("font-weight: bold; color: #E5C07B;")
        else:
            self.v2_status.setText(f"Status: DIFF DETECTED ({pct:.1f}%)")
            self.v2_status.setStyleSheet("font-weight: bold; color: #E06C75;")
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
