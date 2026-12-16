# gui/widgets/strings_widget.py
"""Вкладка просмотра строк прошивки (ASCII и UTF-16) с фильтрацией и переходом в Hex."""

from __future__ import annotations

from typing import List, Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QSpinBox,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.analysis.binary_inspector import BinaryInspector, ExtractedString


class StringsWidget(QWidget):
    """Отображает ASCII и UTF-16 строки, извлечённые из `BinaryInspector`."""

    string_selected = Signal(int)  # address

    def __init__(self, parent=None):
        super().__init__(parent)
        self._inspector: Optional[BinaryInspector] = None
        self._all_strings: List[ExtractedString] = []
        self._setup_ui()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(6)

        bar1 = QHBoxLayout()
        bar1.setSpacing(4)
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Поиск по строкам или адресу...")
        self.search_input.textChanged.connect(self._apply_filter)
        bar1.addWidget(self.search_input, stretch=1)

        self.enc_combo = QComboBox()
        self.enc_combo.addItem("Все", "all")
        self.enc_combo.addItem("ASCII", "ascii")
        self.enc_combo.addItem("UTF-16LE", "utf-16le")
        self.enc_combo.addItem("UTF-16BE", "utf-16be")
        self.enc_combo.currentIndexChanged.connect(self._reload_strings)
        bar1.addWidget(self.enc_combo)
        layout.addLayout(bar1)

        bar2 = QHBoxLayout()
        bar2.setSpacing(4)
        bar2.addWidget(QLabel("Мин.:"))
        self.min_len_spin = QSpinBox()
        self.min_len_spin.setRange(2, 32)
        self.min_len_spin.setValue(4)
        self.min_len_spin.setToolTip("Минимальная длина строки")
        self.min_len_spin.valueChanged.connect(self._reload_strings)
        bar2.addWidget(self.min_len_spin)

        btn_refresh = QPushButton("Обнов.")
        btn_refresh.setStyleSheet("padding: 2px 6px; font-size: 11px;")
        btn_refresh.clicked.connect(self._reload_strings)
        bar2.addWidget(btn_refresh)

        btn_copy = QPushButton("Копир.")
        btn_copy.setStyleSheet("padding: 2px 6px; font-size: 11px;")
        btn_copy.setToolTip("Скопировать выбранную строку")
        btn_copy.clicked.connect(self._copy_selected)
        bar2.addWidget(btn_copy)

        bar2.addStretch()
        self.count_label = QLabel("Строк: 0")
        self.count_label.setStyleSheet("color: #9e9e9e; font-size: 11px;")
        bar2.addWidget(self.count_label)
        layout.addLayout(bar2)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Адрес", "Кодировка", "Длина", "Секция", "Текст"])
        self.tree.setRootIsDecorated(False)
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setSortingEnabled(False)
        mono = QFont("Consolas", 10)
        mono.setStyleHint(QFont.StyleHint.Monospace)
        self.tree.setFont(mono)

        hh = self.tree.header()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)

        self.tree.itemDoubleClicked.connect(self._on_double_click)
        layout.addWidget(self.tree, stretch=1)

        hint = QLabel("Двойной клик по строке откроет её адрес во вкладке Hex & Энтропия.")
        hint.setStyleSheet("color: #888; font-size: 11px;")
        hint.setWordWrap(True)
        hint.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        layout.addWidget(hint)

    def set_inspector(self, inspector: Optional[BinaryInspector]) -> None:
        self._inspector = inspector
        self._reload_strings()

    def _reload_strings(self) -> None:
        if self._inspector is None:
            self._all_strings = []
            self.tree.clear()
            self.count_label.setText("Прошивка не загружена")
            return
        enc = self.enc_combo.currentData()
        include_le = enc in ("all", "utf-16le")
        include_be = True if enc == "utf-16be" else (None if enc == "all" else False)
        self._all_strings = self._inspector.extract_strings(
            min_len=self.min_len_spin.value(),
            include_utf16le=include_le,
            include_utf16be=include_be,
            max_strings=5000,
        )
        self._apply_filter()

    def _apply_filter(self) -> None:
        self.tree.setUpdatesEnabled(False)
        self.tree.clear()
        needle = self.search_input.text().strip().lower()
        enc = self.enc_combo.currentData()
        shown = 0
        for s in self._all_strings:
            if enc != "all" and s.encoding != enc:
                continue
            if needle and needle not in s.text.lower() and needle not in s.address_hex.lower():
                continue
            item = QTreeWidgetItem([s.address_hex, s.encoding, str(s.length), s.section, s.text])
            item.setData(0, Qt.ItemDataRole.UserRole, s.address)
            self.tree.addTopLevelItem(item)
            shown += 1
        self.tree.setUpdatesEnabled(True)
        self.count_label.setText(f"Показано: {shown} / {len(self._all_strings)}")

    def _on_double_click(self, item: QTreeWidgetItem, _col: int) -> None:
        addr = item.data(0, Qt.ItemDataRole.UserRole)
        if isinstance(addr, int):
            self.string_selected.emit(addr)

    def _copy_selected(self) -> None:
        item = self.tree.currentItem()
        if item is not None:
            QApplication.clipboard().setText(item.text(4))
