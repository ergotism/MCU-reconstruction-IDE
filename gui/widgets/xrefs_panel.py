# gui/widgets/xrefs_panel.py
"""Постоянная вкладка перекрёстных ссылок (Xrefs) с поиском и фильтрацией (Stage 6D)."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from PySide6.QtCore import QPoint, Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QSizePolicy,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from gui.theme_manager import get_editor_palette

_MAX_VISIBLE_ROWS = 4000


class XrefsPanelWidget(QWidget):
    """Постоянная панель просмотра, фильтрации и навигации по всем Xrefs."""

    address_selected = Signal(str)

    def __init__(self, parent: Optional[QWidget] = None, *, theme_name: str = "dark"):
        super().__init__(parent)
        self._rows: List[Dict[str, str]] = []
        self._targets_total: int = 0
        self._focus_target: str = ""
        self._pal = get_editor_palette(theme_name)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(4, 4, 4, 4)
        lay.setSpacing(4)

        top = QHBoxLayout()
        self.ed_search = QLineEdit()
        self.ed_search.setPlaceholderText("Фильтр (адрес, функция, цель)...")
        self.ed_search.textChanged.connect(self._rebuild_tree)

        self.cmb_kind = QComboBox()
        for lbl, val in (
            ("Все типы", ""),
            ("call", "call"),
            ("jump", "jump"),
            ("switch", "switch"),
            ("read", "read"),
            ("write", "write"),
            ("data", "data"),
            ("string", "string"),
        ):
            self.cmb_kind.addItem(lbl, val)
        self.cmb_kind.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.cmb_kind.setMinimumContentsLength(6)
        self.cmb_kind.currentIndexChanged.connect(self._rebuild_tree)

        self.btn_clear = QPushButton("×")
        self.btn_clear.setFixedWidth(26)
        self.btn_clear.setToolTip("Сбросить фильтр и фокус")
        self.btn_clear.clicked.connect(self.clear_filter)

        top.addWidget(self.ed_search, 1)
        top.addWidget(self.cmb_kind)
        top.addWidget(self.btn_clear)
        lay.addLayout(top)

        self.lbl_focus = QLabel("")
        self.lbl_focus.setWordWrap(True)
        self.lbl_focus.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.lbl_focus.setVisible(False)
        lay.addWidget(self.lbl_focus)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Откуда", "Функция", "Тип", "Цель", "Имя цели"])
        self.tree.setRootIsDecorated(False)
        self.tree.setAlternatingRowColors(True)
        self.tree.setSortingEnabled(True)
        hdr = self.tree.header()
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        hdr.setStretchLastSection(True)
        self.tree.itemDoubleClicked.connect(self._on_double_click)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._on_context_menu)
        lay.addWidget(self.tree, 1)

        self.lbl_count = QLabel("Ссылок: 0")
        self.lbl_count.setWordWrap(True)
        self.lbl_count.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        lay.addWidget(self.lbl_count)

        self.apply_theme(theme_name)

    def apply_theme(self, theme_name: str) -> None:
        self._pal = get_editor_palette(theme_name)
        muted = self._pal["text_muted"]
        acc = self._pal["accent_text"]
        self.lbl_count.setStyleSheet(f"font-size: 11px; color: {muted};")
        self.lbl_focus.setStyleSheet(f"font-size: 11px; color: {acc}; font-weight: bold;")

    def set_xrefs(
        self,
        xrefs_map: Dict[str, List[Dict[str, Any]]],
        name_resolver: Optional[Callable[[str], str]] = None,
    ) -> None:
        rows: List[Dict[str, str]] = []
        targets = 0
        for target_addr, items in sorted((xrefs_map or {}).items()):
            if not items:
                continue
            targets += 1
            tname = ""
            if name_resolver is not None:
                try:
                    tname = str(name_resolver(target_addr) or "")
                except Exception:
                    tname = ""
            for it in items:
                rows.append({
                    "from_addr": str(it.get("from_addr") or ""),
                    "from_func": str(it.get("from_func") or ""),
                    "kind": str(it.get("kind") or "").lower(),
                    "target_addr": str(target_addr),
                    "target_name": tname,
                })
        self._rows = rows
        self._targets_total = targets
        self._rebuild_tree()

    def focus_on_target(self, target_addr: str) -> None:
        self._focus_target = (target_addr or "").strip().lower()
        if self._focus_target:
            self.lbl_focus.setText(f"Фокус на цели: {target_addr} (нажмите × для сброса)")
            self.lbl_focus.setVisible(True)
        else:
            self.lbl_focus.setVisible(False)
        self._rebuild_tree()

    def clear_filter(self) -> None:
        self._focus_target = ""
        self.lbl_focus.setVisible(False)
        self.ed_search.blockSignals(True)
        self.cmb_kind.blockSignals(True)
        self.ed_search.clear()
        self.cmb_kind.setCurrentIndex(0)
        self.ed_search.blockSignals(False)
        self.cmb_kind.blockSignals(False)
        self._rebuild_tree()

    def _rebuild_tree(self) -> None:
        q = self.ed_search.text().strip().lower()
        kind_f = str(self.cmb_kind.currentData() or "").lower()
        foc = self._focus_target

        self.tree.setSortingEnabled(False)
        self.tree.clear()
        shown = 0
        matched = 0
        for r in self._rows:
            if foc and r["target_addr"].lower() != foc and r["from_addr"].lower() != foc:
                continue
            if kind_f and r["kind"] != kind_f:
                continue
            if q and not (
                q in r["from_addr"].lower()
                or q in r["from_func"].lower()
                or q in r["target_addr"].lower()
                or q in r["target_name"].lower()
            ):
                continue
            matched += 1
            if shown < _MAX_VISIBLE_ROWS:
                item = QTreeWidgetItem([
                    r["from_addr"],
                    r["from_func"],
                    r["kind"],
                    r["target_addr"],
                    r["target_name"],
                ])
                item.setData(0, Qt.ItemDataRole.UserRole, r["from_addr"])
                item.setData(3, Qt.ItemDataRole.UserRole, r["target_addr"])
                self.tree.addTopLevelItem(item)
                shown += 1
        self.tree.setSortingEnabled(True)

        trunc = f" (показаны первые {shown})" if matched > shown else ""
        self.lbl_count.setText(f"Ссылок: {matched} / {len(self._rows)} (целей: {self._targets_total}){trunc}")

    def _on_double_click(self, item: QTreeWidgetItem, _col: int) -> None:
        addr = item.data(0, Qt.ItemDataRole.UserRole) or item.data(3, Qt.ItemDataRole.UserRole)
        if addr:
            self.address_selected.emit(str(addr))

    def _on_context_menu(self, pos: QPoint) -> None:
        item = self.tree.itemAt(pos)
        if item is None:
            return
        src = str(item.data(0, Qt.ItemDataRole.UserRole) or "")
        dst = str(item.data(3, Qt.ItemDataRole.UserRole) or "")
        menu = QMenu(self)
        if src:
            menu.addAction(f"Перейти к источнику ({src})", lambda: self.address_selected.emit(src))
        if dst:
            menu.addAction(f"Перейти к цели ({dst})", lambda: self.address_selected.emit(dst))
            menu.addAction(f"Фильтровать по {dst}", lambda: self.focus_on_target(dst))
        menu.exec(self.tree.viewport().mapToGlobal(pos))
