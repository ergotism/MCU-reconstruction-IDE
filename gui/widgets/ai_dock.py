# gui/widgets/ai_dock.py
import re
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

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QGridLayout, QGroupBox, QHBoxLayout, QHeaderView, QLabel,
    QLineEdit, QListWidget, QListWidgetItem, QPlainTextEdit,
    QProgressBar, QPushButton, QSizePolicy, QTabWidget, QTextEdit,
    QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
)
from core.config_manager import config
from core.i18n import tr
from gui.theme_manager import get_editor_palette
from gui.widgets.xrefs_panel import XrefsPanelWidget

_FINDING_ADDR_RE = re.compile(r"@\s*(0x[0-9a-fA-F]+)")


class AIDockWidget(QWidget):
    """Панель анализа, аудита, слоёв символов и опционального AI-агента (Git вынесен в отдельное окно)."""

    run_agent_requested = Signal(str, bool)   # (goal, read_only)
    stop_agent_requested = Signal()
    clear_agent_requested = Signal()
    undo_requested = Signal()
    redo_requested = Signal()
    promote_symbol_requested = Signal(str)    # symbol_key
    symbol_activated = Signal(str)            # address_hex or symbol key
    finding_activated = Signal(str)           # address_hex
    xref_activated = Signal(str)              # address_hex
    open_settings_requested = Signal()

    def __init__(self, parent=None, theme_name: str = "dark"):
        super().__init__(parent)
        self._pal = get_editor_palette(theme_name)
        self._all_symbols: list[dict[str, Any]] = []
        self.setMinimumWidth(280)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)

        self.tabs = QTabWidget(self)
        self.tabs.setUsesScrollButtons(True)
        self.tabs.setElideMode(Qt.TextElideMode.ElideRight)
        layout.addWidget(self.tabs)

        # --- Вкладка 1: Аудит и верификация ---
        audit_tab = QWidget()
        audit_lay = QVBoxLayout(audit_tab)
        audit_lay.setContentsMargins(4, 6, 4, 4)

        self.v1_group = QGroupBox(tr("v1_title"))
        v1_lay = QVBoxLayout(self.v1_group)
        self.v1_status = QLabel("Status: Not Verified")
        self.v1_status.setStyleSheet(f"font-weight: bold; color: {self._pal['text_muted']};")
        self.v1_status.setWordWrap(True)
        self.v1_sha = QLabel("Canonical SHA-256: ---")
        self.v1_sha.setStyleSheet(f"font-size: 10px; color: {self._pal['text_muted']};")
        self.v1_sha.setWordWrap(True)
        self.v1_sha.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        v1_lay.addWidget(self.v1_status)
        v1_lay.addWidget(self.v1_sha)
        audit_lay.addWidget(self.v1_group)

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
        audit_lay.addWidget(self.v2_group)

        self.bugs_group = QGroupBox(tr("bugs_title"))
        bugs_lay = QVBoxLayout(self.bugs_group)
        self.bugs_list = QListWidget()
        self.bugs_list.setMinimumHeight(45)
        self.bugs_list.setToolTip("Двойной клик по находке — переход к адресу в ASM")
        self.bugs_list.itemDoubleClicked.connect(self._on_finding_double_clicked)
        bugs_lay.addWidget(self.bugs_list)
        audit_lay.addWidget(self.bugs_group)

        self.notes_group = QGroupBox(tr("notes_title"))
        notes_lay = QVBoxLayout(self.notes_group)
        self.ai_notes = QTextEdit()
        self.ai_notes.setMinimumHeight(45)
        self.ai_notes.setReadOnly(True)
        notes_lay.addWidget(self.ai_notes)
        audit_lay.addWidget(self.notes_group)

        self.tabs.addTab(audit_tab, tr("ai_tab_audit"))

        # --- Вкладка 2: Внутренний AI-агент (опционально) ---
        agent_tab = QWidget()
        agent_lay = QVBoxLayout(agent_tab)
        agent_lay.setContentsMargins(4, 6, 4, 4)

        self.lbl_ai_mode_banner = QLabel()
        self.lbl_ai_mode_banner.setWordWrap(True)
        self.lbl_ai_mode_banner.setStyleSheet("padding: 4px 6px; font-size: 11px; border-radius: 4px;")
        agent_lay.addWidget(self.lbl_ai_mode_banner)

        preset_grid = QGridLayout()
        preset_grid.setContentsMargins(0, 0, 0, 0)
        preset_grid.setSpacing(4)
        for idx_p, (label, prompt) in enumerate((
            ("Аннотировать", "Проанализируй и проаннотируй основные функции: задай понятные имена, описания и комментарии."),
            ("Баги", "Найди потенциальные баги, гонки ISR, отсутствующий volatile и переполнения, добавь находки."),
            ("Строки", "Изучи строки прошивки через list_strings и объясни, на какие протоколы, версии или режимы они указывают."),
            ("Обзор", "Сделай краткий обзор архитектуры и точек входа прошивки."),
        )):
            btn = QPushButton(label)
            btn.setStyleSheet("padding: 2px 6px; font-size: 11px;")
            btn.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
            btn.setToolTip(prompt)
            btn.clicked.connect(lambda _=False, p=prompt: self.agent_input.setText(p))
            preset_grid.addWidget(btn, idx_p // 2, idx_p % 2)
        agent_lay.addLayout(preset_grid)

        self.agent_log = QPlainTextEdit()
        self.agent_log.setMinimumHeight(55)
        self.agent_log.setReadOnly(True)
        self.agent_log.setPlaceholderText("Журнал вызовов инструментов и ответов внутреннего AI-агента...")
        agent_lay.addWidget(self.agent_log, 1)

        opts_col = QVBoxLayout()
        opts_col.setContentsMargins(0, 0, 0, 0)
        opts_col.setSpacing(2)
        self.agent_read_only_chk = QCheckBox(tr("agent_read_only"))
        self.agent_read_only_chk.setStyleSheet("font-size: 11px;")
        self.agent_review_chk = QCheckBox(tr("agent_review_chk"))
        self.agent_review_chk.setStyleSheet("font-size: 11px;")
        self.agent_review_chk.setChecked(bool(config.get("agent_review_before_apply", True)))
        self.agent_review_chk.setToolTip("Показать диалог «Было → Стало» перед применением правок агента.")
        self.btn_agent_clear = QPushButton(tr("agent_clear_chat"))
        self.btn_agent_clear.setStyleSheet("padding: 2px 6px; font-size: 11px;")
        self.btn_agent_clear.clicked.connect(self._emit_clear_agent)
        opts_row1 = QHBoxLayout()
        opts_row1.setContentsMargins(0, 0, 0, 0)
        opts_row1.addWidget(self.agent_read_only_chk, 1)
        opts_row1.addWidget(self.btn_agent_clear)
        opts_col.addLayout(opts_row1)
        opts_col.addWidget(self.agent_review_chk)
        agent_lay.addLayout(opts_col)

        self.agent_input = QLineEdit()
        self.agent_input.setPlaceholderText(tr("agent_placeholder"))
        self.agent_input.returnPressed.connect(self._emit_run_agent)
        agent_lay.addWidget(self.agent_input)

        run_row = QHBoxLayout()
        run_row.setContentsMargins(0, 0, 0, 0)
        run_row.setSpacing(4)
        self.btn_agent_run = QPushButton(tr("agent_run"))
        self.btn_agent_run.setStyleSheet("padding: 3px 8px; font-size: 11px;")
        self.btn_agent_run.clicked.connect(self._emit_run_agent)
        self.btn_agent_stop = QPushButton(tr("agent_stop"))
        self.btn_agent_stop.setStyleSheet("padding: 3px 8px; font-size: 11px;")
        self.btn_agent_stop.setEnabled(False)
        self.btn_agent_stop.clicked.connect(self.stop_agent_requested.emit)
        run_row.addWidget(self.btn_agent_run, 1)
        run_row.addWidget(self.btn_agent_stop)
        agent_lay.addLayout(run_row)

        hist_row = QHBoxLayout()
        hist_row.setContentsMargins(0, 0, 0, 0)
        hist_row.setSpacing(4)
        self.btn_undo = QPushButton(tr("agent_undo"))
        self.btn_undo.setStyleSheet("padding: 2px 6px; font-size: 11px;")
        self.btn_undo.setEnabled(False)
        self.btn_undo.clicked.connect(self.undo_requested.emit)
        self.btn_redo = QPushButton(tr("agent_redo"))
        self.btn_redo.setStyleSheet("padding: 2px 6px; font-size: 11px;")
        self.btn_redo.setEnabled(False)
        self.btn_redo.clicked.connect(self.redo_requested.emit)
        self.lbl_history = QLabel("История: 0")
        self.lbl_history.setStyleSheet(f"font-size: 11px; color: {self._pal['text_muted']};")
        hist_row.addWidget(self.btn_undo)
        hist_row.addWidget(self.btn_redo)
        hist_row.addStretch()
        hist_row.addWidget(self.lbl_history)
        agent_lay.addLayout(hist_row)

        self.tabs.addTab(agent_tab, tr("ai_tab_agent"))

        # --- Вкладка 3: Символы и слои (user > imported > ai > auto) ---
        sym_tab = QWidget()
        sym_lay = QVBoxLayout(sym_tab)
        sym_lay.setContentsMargins(4, 6, 4, 4)

        sym_filter_row = QHBoxLayout()
        self.sym_search_input = QLineEdit()
        self.sym_search_input.setPlaceholderText("Фильтр по имени/адресу...")
        self.sym_search_input.textChanged.connect(self._render_symbols)
        sym_filter_row.addWidget(self.sym_search_input, 1)

        self.sym_layer_combo = QComboBox()
        for val, lbl in (("all", "Все слои"), ("user", "user"), ("imported", "imported"), ("ai", "ai"), ("auto", "auto")):
            self.sym_layer_combo.addItem(lbl, val)
        self.sym_layer_combo.currentIndexChanged.connect(self._render_symbols)
        sym_filter_row.addWidget(self.sym_layer_combo)
        sym_lay.addLayout(sym_filter_row)

        self.symbols_tree = QTreeWidget()
        self.symbols_tree.setColumnCount(4)
        self.symbols_tree.setHeaderLabels(["Исходное", "Имя", "Слой", "Тип / AI"])
        self.symbols_tree.setRootIsDecorated(False)
        self.symbols_tree.setToolTip("Двойной клик — перейти к символу в ASM")
        self.symbols_tree.header().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.symbols_tree.header().setStretchLastSection(True)
        self.symbols_tree.itemDoubleClicked.connect(self._on_symbol_double_clicked)
        sym_lay.addWidget(self.symbols_tree, 1)

        sym_btns = QHBoxLayout()
        self.btn_promote = QPushButton(tr("symbols_promote"))
        self.btn_promote.clicked.connect(self._emit_promote)
        self.lbl_symbols_count = QLabel("0")
        self.lbl_symbols_count.setStyleSheet(f"font-size: 11px; color: {self._pal['text_muted']};")
        sym_btns.addWidget(self.btn_promote)
        sym_btns.addStretch()
        sym_btns.addWidget(self.lbl_symbols_count)
        sym_lay.addLayout(sym_btns)

        self.tabs.addTab(sym_tab, tr("ai_tab_symbols"))

        # --- Вкладка 4: Постоянная панель Xrefs ---
        self.xrefs_panel = XrefsPanelWidget(self, theme_name=theme_name)
        self.xrefs_panel.address_selected.connect(self.xref_activated.emit)
        self.tabs.addTab(self.xrefs_panel, tr("ai_tab_xrefs"))

        self.update_ai_mode_banner()
        self.apply_theme(theme_name)

    def update_ai_mode_banner(self) -> None:
        provider = str(config.get("ai_provider", "offline")).strip().lower()
        model = str(config.get("ai_model", "")).strip()
        if provider == "offline":
            self.lbl_ai_mode_banner.setText(
                "Режим: OFFLINE (без AI). Используйте «Автоанализ» на панели инструментов. "
                "Чтобы включить AI-агента, выберите Ollama или API-провайдера в Настройках."
            )
            self.lbl_ai_mode_banner.setStyleSheet(
                f"padding: 4px 6px; font-size: 11px; border: 1px solid {self._pal['border']}; "
                f"color: {self._pal['text_muted']}; background: {self._pal['gutter_bg']};"
            )
        elif provider == "ollama":
            self.lbl_ai_mode_banner.setText(f"AI-режим: локальный Ollama · {model or '(модель не задана)'}")
            self.lbl_ai_mode_banner.setStyleSheet(
                f"padding: 4px 6px; font-size: 11px; border: 1px solid {self._pal['border']}; "
                f"color: {self._pal['term_ok']}; background: {self._pal['gutter_bg']};"
            )
        else:
            has_key = bool(config.get(f"{provider}_api_key"))
            status = "ключ задан" if has_key else "ключ не задан"
            color = self._pal["hl_label"] if has_key else self._pal["term_err"]
            self.lbl_ai_mode_banner.setText(f"AI-режим: {provider} · {model or '—'} ({status})")
            self.lbl_ai_mode_banner.setStyleSheet(
                f"padding: 4px 6px; font-size: 11px; border: 1px solid {self._pal['border']}; "
                f"color: {color}; background: {self._pal['gutter_bg']};"
            )

    def _emit_run_agent(self) -> None:
        goal = self.agent_input.text().strip()
        if not goal:
            return
        self.run_agent_requested.emit(goal, self.agent_read_only_chk.isChecked())

    def _emit_clear_agent(self) -> None:
        self.clear_agent_chat()
        self.clear_agent_requested.emit()

    def clear_agent_chat(self) -> None:
        self.agent_log.clear()

    def review_before_apply(self) -> bool:
        return self.agent_review_chk.isChecked()

    def _emit_promote(self) -> None:
        item = self.symbols_tree.currentItem()
        if item is None:
            return
        key = item.data(0, Qt.ItemDataRole.UserRole)
        if key:
            self.promote_symbol_requested.emit(str(key))

    def _on_symbol_double_clicked(self, item: QTreeWidgetItem, _col: int) -> None:
        addr = item.data(1, Qt.ItemDataRole.UserRole)
        key = item.data(0, Qt.ItemDataRole.UserRole)
        target = str(addr or key or "")
        if target:
            self.symbol_activated.emit(target)

    def _on_finding_double_clicked(self, item: QListWidgetItem) -> None:
        addr = item.data(Qt.ItemDataRole.UserRole)
        if not addr:
            m = _FINDING_ADDR_RE.search(item.text())
            addr = m.group(1) if m else ""
        if addr:
            self.finding_activated.emit(str(addr))

    def set_agent_busy(self, busy: bool) -> None:
        self.btn_agent_run.setEnabled(not busy)
        self.agent_input.setEnabled(not busy)
        self.btn_agent_clear.setEnabled(not busy)
        self.agent_read_only_chk.setEnabled(not busy)
        self.agent_review_chk.setEnabled(not busy)
        self.btn_agent_stop.setEnabled(busy)

    def append_agent_log(self, text: str) -> None:
        # QPlainTextEdit.appendPlainText исключает интерпретацию HTML
        self.agent_log.appendPlainText(str(text))

    def set_history_state(self, can_undo: bool, can_redo: bool, count: int) -> None:
        self.btn_undo.setEnabled(bool(can_undo))
        self.btn_redo.setEnabled(bool(can_redo))
        self.lbl_history.setText(f"История: {int(count)}")

    def set_symbols(self, symbols: list[dict[str, Any]]) -> None:
        self._all_symbols = list(symbols or [])
        self._render_symbols()

    def _render_symbols(self) -> None:
        self.symbols_tree.clear()
        q = self.sym_search_input.text().strip().lower()
        layer_filter = str(self.sym_layer_combo.currentData() or "all")
        shown = 0
        for sym in self._all_symbols:
            layer = str(sym.get("layer") or "original")
            if layer_filter != "all" and layer != layer_filter:
                continue
            orig = str(sym.get("original_name") or sym.get("key", ""))
            scope = str(sym.get("scope") or "")
            if scope:
                orig = f"{scope}.{orig}"
            name = str(sym.get("name") or "")
            addr = str(sym.get("address") or "")
            vtype = str(sym.get("var_type") or "")
            shadowed = str(sym.get("shadowed_ai") or "")
            extra_col = f"{vtype}" + (f" | AI: {shadowed}" if shadowed else "") if vtype else shadowed
            if q and q not in orig.lower() and q not in name.lower() and q not in addr.lower() and q not in vtype.lower():
                continue
            row = QTreeWidgetItem([orig, name, layer, extra_col])
            row.setData(0, Qt.ItemDataRole.UserRole, str(sym.get("key", "")))
            row.setData(1, Qt.ItemDataRole.UserRole, addr or orig)
            self.symbols_tree.addTopLevelItem(row)
            shown += 1
        total = len(self._all_symbols)
        self.lbl_symbols_count.setText(f"Показано: {shown} / {total}" if shown != total else f"Всего: {total}")

    def apply_theme(self, theme_name: str = "dark") -> None:
        self._pal = get_editor_palette(theme_name)
        self.bugs_list.setStyleSheet(
            f"QListWidget {{ background-color: {self._pal['editor_bg']}; color: {self._pal['bug_fg']}; }}"
        )
        self.ai_notes.setStyleSheet("")
        self.v1_sha.setStyleSheet(f"font-size: 10px; color: {self._pal['text_muted']};")
        self.lbl_history.setStyleSheet(f"font-size: 11px; color: {self._pal['text_muted']};")
        self.lbl_symbols_count.setStyleSheet(f"font-size: 11px; color: {self._pal['text_muted']};")
        self.xrefs_panel.apply_theme(theme_name)
        self.update_ai_mode_banner()

    def retranslate_ui(self) -> None:
        self.tabs.setTabText(0, tr("ai_tab_audit"))
        self.tabs.setTabText(1, tr("ai_tab_agent"))
        self.tabs.setTabText(2, tr("ai_tab_symbols"))
        self.tabs.setTabText(3, tr("ai_tab_xrefs"))
        self.v1_group.setTitle(tr("v1_title"))
        self.v2_group.setTitle(tr("v2_title"))
        self.bugs_group.setTitle(tr("bugs_title"))
        self.notes_group.setTitle(tr("notes_title"))
        self.agent_read_only_chk.setText(tr("agent_read_only"))
        self.agent_review_chk.setText(tr("agent_review_chk"))
        self.btn_agent_clear.setText(tr("agent_clear_chat"))
        self.agent_input.setPlaceholderText(tr("agent_placeholder"))
        self.btn_agent_run.setText(tr("agent_run"))
        self.btn_agent_stop.setText(tr("agent_stop"))
        self.btn_undo.setText(tr("agent_undo"))
        self.btn_redo.setText(tr("agent_redo"))
        self.btn_promote.setText(tr("symbols_promote"))
        self.update_ai_mode_banner()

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

    def set_v1_read_only(self, backend_name: str, note: str = ""):
        self.v1_status.setText(f"Status: READ-ONLY ({backend_name})")
        self.v1_status.setStyleSheet(f"font-weight: bold; color: {self._pal['hl_mnemonic']};")
        self.v1_status.setToolTip(str(note or ""))
        self.v1_sha.setText("Обратная сборка не поддерживается")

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
            addr = ""
            if isinstance(b, dict):
                sev = str(b.get("severity", "INFO"))
                addr = str(b.get("line_or_address") or b.get("address") or "")
                desc = str(b.get("description", ""))
                layer = str(b.get("layer") or "")
                ltag = f"[{layer}] " if layer else ""
                text = f"{ltag}[{sev}] @ {addr}: {desc}" if addr else f"{ltag}[{sev}]: {desc}"
            else:
                text = f"[INFO]: {b}"
            item = QListWidgetItem(text)
            if addr:
                item.setData(Qt.ItemDataRole.UserRole, addr)
            self.bugs_list.addItem(item)

    def set_notes(self, notes: str):
        # Используем setPlainText вместо setText, чтобы исключить HTML/rich-text инъекцию от LLM
        self.ai_notes.setPlainText(str(notes or ""))

    def set_xrefs(self, xrefs_map: dict[str, list[dict[str, Any]]], name_resolver=None) -> None:
        self.xrefs_panel.set_xrefs(xrefs_map, name_resolver=name_resolver)

    def focus_xref_target(self, target_addr: str) -> None:
        self.xrefs_panel.focus_on_target(target_addr)
        self.tabs.setCurrentWidget(self.xrefs_panel)
