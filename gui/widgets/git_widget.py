# gui/widgets/git_widget.py
"""Вкладка версионирования ASM/C++ кода проекта через локальный Git."""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFont, QSyntaxHighlighter, QTextCharFormat
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.git_tracker import ProjectGitTracker


class DiffHighlighter(QSyntaxHighlighter):
    """Подсветка unified diff (+ / - / @@ / заголовки)."""

    def __init__(self, document):
        super().__init__(document)
        self.fmt_add = QTextCharFormat()
        self.fmt_add.setForeground(QColor("#89d185"))
        self.fmt_add.setBackground(QColor(46, 160, 67, 40))

        self.fmt_del = QTextCharFormat()
        self.fmt_del.setForeground(QColor("#f48771"))
        self.fmt_del.setBackground(QColor(248, 81, 73, 40))

        self.fmt_hunk = QTextCharFormat()
        self.fmt_hunk.setForeground(QColor("#569cd6"))
        self.fmt_hunk.setFontWeight(QFont.Weight.Bold)

        self.fmt_meta = QTextCharFormat()
        self.fmt_meta.setForeground(QColor("#9e9e9e"))
        self.fmt_meta.setFontWeight(QFont.Weight.Bold)

    def highlightBlock(self, text: str) -> None:
        if text.startswith("@@"):
            self.setFormat(0, len(text), self.fmt_hunk)
        elif text.startswith(("diff --git", "index ", "--- ", "+++ ")):
            self.setFormat(0, len(text), self.fmt_meta)
        elif text.startswith("+"):
            self.setFormat(0, len(text), self.fmt_add)
        elif text.startswith("-"):
            self.setFormat(0, len(text), self.fmt_del)


class GitWidget(QWidget):
    """UI для инициализации Git, коммитов, просмотра diff и отката файлов проекта."""

    file_restored = Signal(str)  # relative path inside project
    request_save_before_commit = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self._tracker: Optional[ProjectGitTracker] = None
        self._setup_ui()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(6)

        # Статус + init
        top = QHBoxLayout()
        self.status_label = QLabel("Проект не открыт")
        self.status_label.setStyleSheet("font-size: 11px; color: #cccccc;")
        top.addWidget(self.status_label, stretch=1)

        self.btn_init = QPushButton("Включить Git")
        self.btn_init.setObjectName("PrimaryBtn")
        self.btn_init.clicked.connect(self._on_init)
        top.addWidget(self.btn_init)

        self.btn_refresh = QPushButton("Обновить")
        self.btn_refresh.clicked.connect(self.refresh)
        top.addWidget(self.btn_refresh)
        layout.addLayout(top)

        # Строка коммита
        commit_row = QHBoxLayout()
        self.msg_input = QLineEdit()
        self.msg_input.setPlaceholderText("Сообщение коммита (напр. Переименовал UART init)...")
        self.msg_input.returnPressed.connect(self._on_commit)
        commit_row.addWidget(self.msg_input, stretch=1)

        self.btn_commit = QPushButton("Коммит")
        self.btn_commit.clicked.connect(self._on_commit)
        commit_row.addWidget(self.btn_commit)

        self.btn_cur_diff = QPushButton("Текущий diff")
        self.btn_cur_diff.clicked.connect(self._show_working_diff)
        commit_row.addWidget(self.btn_cur_diff)
        layout.addLayout(commit_row)

        # Сплиттер: лог коммитов / diff + откат
        splitter = QSplitter(Qt.Orientation.Vertical)

        self.log_tree = QTreeWidget()
        self.log_tree.setHeaderLabels(["Хеш", "Дата", "Сообщение"])
        self.log_tree.setRootIsDecorated(False)
        self.log_tree.setAlternatingRowColors(True)
        hh = self.log_tree.header()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.log_tree.currentItemChanged.connect(self._on_commit_selected)
        splitter.addWidget(self.log_tree)

        diff_box = QWidget()
        dl = QVBoxLayout(diff_box)
        dl.setContentsMargins(0, 0, 0, 0)
        dl.setSpacing(4)

        restore_row = QHBoxLayout()
        restore_row.addWidget(QLabel("Файл коммита:"))
        self.file_combo = QComboBox()
        restore_row.addWidget(self.file_combo, stretch=1)

        self.btn_restore = QPushButton("Восстановить файл")
        self.btn_restore.clicked.connect(self._on_restore_file)
        restore_row.addWidget(self.btn_restore)
        dl.addLayout(restore_row)

        self.diff_view = QPlainTextEdit()
        self.diff_view.setReadOnly(True)
        self.diff_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        mono = QFont("Consolas", 9)
        mono.setStyleHint(QFont.StyleHint.Monospace)
        self.diff_view.setFont(mono)
        self._highlighter = DiffHighlighter(self.diff_view.document())
        dl.addWidget(self.diff_view, stretch=1)

        splitter.addWidget(diff_box)
        splitter.setSizes([180, 260])
        layout.addWidget(splitter, stretch=1)

        self._set_repo_controls_enabled(False)

    def _set_repo_controls_enabled(self, enabled: bool) -> None:
        self.msg_input.setEnabled(enabled)
        self.btn_commit.setEnabled(enabled)
        self.btn_cur_diff.setEnabled(enabled)
        self.log_tree.setEnabled(enabled)
        self.file_combo.setEnabled(enabled)
        self.btn_restore.setEnabled(enabled)

    def set_tracker(self, tracker: Optional[ProjectGitTracker]) -> None:
        self._tracker = tracker
        self.refresh()

    def refresh(self) -> None:
        self.log_tree.clear()
        self.file_combo.clear()
        if self._tracker is None:
            self.status_label.setText("Проект не открыт")
            self.btn_init.setVisible(False)
            self.btn_refresh.setEnabled(False)
            self._set_repo_controls_enabled(False)
            self.diff_view.clear()
            return

        self.btn_refresh.setEnabled(True)
        if not self._tracker.is_git_installed():
            self.status_label.setText("git не найден в PATH")
            self.btn_init.setVisible(False)
            self._set_repo_controls_enabled(False)
            return

        if not self._tracker.is_initialized():
            self.status_label.setText("Git не инициализирован в этом проекте (backup/ исключён автоматически)")
            self.btn_init.setVisible(True)
            self._set_repo_controls_enabled(False)
            self.diff_view.setPlainText("Нажмите «Включить Git», чтобы отслеживать историю ASM, C++ и analysis_db.json.")
            return

        self.btn_init.setVisible(False)
        self._set_repo_controls_enabled(True)
        st = self._tracker.status()
        changed_n = len(st.get("entries", []))
        self.status_label.setText(f"Git активен · несохранённых изменений: {changed_n}")

        for c in self._tracker.log(limit=50):
            date_short = c.date[:16].replace("T", " ")
            item = QTreeWidgetItem([c.short_hash, date_short, c.message])
            item.setData(0, Qt.ItemDataRole.UserRole, c.hash)
            self.log_tree.addTopLevelItem(item)

        if self.log_tree.topLevelItemCount() > 0:
            self.log_tree.setCurrentItem(self.log_tree.topLevelItem(0))

    def _on_init(self) -> None:
        if self._tracker is None:
            return
        res = self._tracker.init_repo()
        if not res.get("success"):
            QMessageBox.warning(self, "Git", f"Не удалось инициализировать репозиторий:\n{res.get('error')}")
            return
        self.refresh()

    def _on_commit(self) -> None:
        if self._tracker is None or not self._tracker.is_initialized():
            return
        self.request_save_before_commit.emit()
        msg = self.msg_input.text().strip() or "Manual checkpoint"
        res = self._tracker.commit(msg)
        if not res.get("success"):
            QMessageBox.warning(self, "Git", f"Ошибка коммита:\n{res.get('error')}")
            return
        if not res.get("committed"):
            QMessageBox.information(self, "Git", "Нет изменений для коммита.")
            return
        self.msg_input.clear()
        self.refresh()

    def _show_working_diff(self) -> None:
        if self._tracker is None or not self._tracker.is_initialized():
            return
        diff_text = self._tracker.diff()
        self.diff_view.setPlainText(diff_text or "(Рабочая директория чиста — незакоммиченных изменений нет.)")

    def _on_commit_selected(self, current: Optional[QTreeWidgetItem], _prev) -> None:
        if current is None or self._tracker is None or not self._tracker.is_initialized():
            return
        rev = current.data(0, Qt.ItemDataRole.UserRole)
        if not rev:
            return
        self.diff_view.setPlainText(self._tracker.show_commit_diff(rev) or "(Пустой diff)")
        self.file_combo.clear()
        for fpath in self._tracker.list_commit_files(rev):
            self.file_combo.addItem(fpath)
        self.btn_restore.setEnabled(self.file_combo.count() > 0)

    def _on_restore_file(self) -> None:
        if self._tracker is None:
            return
        item = self.log_tree.currentItem()
        rel_path = self.file_combo.currentText().strip()
        if item is None or not rel_path:
            return
        rev = item.data(0, Qt.ItemDataRole.UserRole)
        short = item.text(0)
        reply = QMessageBox.question(
            self,
            "Восстановление файла",
            f"Заменить текущий файл «{rel_path}» версией из коммита {short}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        try:
            self._tracker.restore_file(rev, rel_path)
        except Exception as exc:
            QMessageBox.warning(self, "Git", f"Не удалось восстановить файл:\n{exc}")
            return
        self.file_restored.emit(rel_path)
        self.refresh()
