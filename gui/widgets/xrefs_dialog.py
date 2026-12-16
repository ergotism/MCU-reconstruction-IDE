# gui/widgets/xrefs_dialog.py
"""Диалог просмотра перекрёстных ссылок (Xrefs) с переходом по двойному клику."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

_KIND_LABELS = {
    "call": "вызов (call)",
    "jump": "переход (jump)",
    "read": "чтение (read)",
    "write": "запись (write)",
    "data": "ссылка (data)",
}


class XrefsDialog(QDialog):
    """Показывает входящие Xrefs для адреса / функции / переменной."""

    address_selected = Signal(str)

    def __init__(
        self,
        title_label: str,
        target_addr: str,
        xrefs: List[Dict[str, Any]],
        parent: Optional[QWidget] = None,
    ):
        super().__init__(parent)
        self.setWindowTitle(f"Xrefs: {title_label}")
        self.resize(580, 360)

        lay = QVBoxLayout(self)
        lay.addWidget(QLabel(f"Перекрёстные ссылки на {title_label} ({target_addr}) — всего: {len(xrefs)}"))

        self.tree = QTreeWidget()
        self.tree.setColumnCount(3)
        self.tree.setHeaderLabels(["Откуда (адрес)", "Тип", "Функция"])
        self.tree.setRootIsDecorated(False)
        self.tree.setAlternatingRowColors(True)
        self.tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.tree.header().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        for xr in xrefs:
            fa = str(xr.get("from_addr", ""))
            kind = str(xr.get("kind", ""))
            ff = str(xr.get("from_func", ""))
            item = QTreeWidgetItem([fa, _KIND_LABELS.get(kind, kind), ff])
            item.setData(0, Qt.ItemDataRole.UserRole, fa)
            self.tree.addTopLevelItem(item)
        self.tree.itemDoubleClicked.connect(self._on_jump)
        lay.addWidget(self.tree, stretch=1)

        btns = QHBoxLayout()
        btn_go = QPushButton("Перейти")
        btn_go.clicked.connect(self._on_jump)
        btn_go.setEnabled(bool(xrefs))
        btn_close = QPushButton("Закрыть")
        btn_close.clicked.connect(self.close)
        btns.addStretch()
        btns.addWidget(btn_go)
        btns.addWidget(btn_close)
        lay.addLayout(btns)

    def _on_jump(self) -> None:
        item = self.tree.currentItem()
        if item is None:
            return
        addr = item.data(0, Qt.ItemDataRole.UserRole)
        if addr:
            self.address_selected.emit(str(addr))
            self.accept()
