# gui/widgets/hex_entropy_widget.py
"""Hex-просмотрщик прошивки с постраничной навигацией и интерактивной картой энтропии."""

from __future__ import annotations

from typing import List, Optional

from PySide6.QtCore import QEvent, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen, QTextCursor
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QToolTip,
    QVBoxLayout,
    QWidget,
)

from core.analysis.binary_inspector import BinaryInspector, EntropyBlock


def _entropy_color(entropy: float) -> QColor:
    if entropy < 0.5:
        return QColor("#525252")   # пустота / 0x00 / 0xFF
    if entropy < 3.5:
        return QColor("#3b82f6")   # таблицы / разреженные данные / строки
    if entropy < 6.2:
        return QColor("#22c55e")   # машинный код
    if entropy < 7.2:
        return QColor("#f59e0b")   # плотный код / калибровки / константы
    return QColor("#ef4444")       # сжато / зашифровано


class EntropyBarWidget(QWidget):
    """Интерактивная полоса энтропии Шеннона по блокам выбранного сегмента."""

    address_clicked = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._blocks: List[EntropyBlock] = []
        self._cursor_address: Optional[int] = None
        self.setMinimumHeight(44)
        self.setMaximumHeight(56)
        self.setMouseTracking(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def set_blocks(self, blocks: List[EntropyBlock]) -> None:
        self._blocks = list(blocks)
        self.update()

    def set_cursor_address(self, address: Optional[int]) -> None:
        self._cursor_address = address
        self.update()

    def _block_at_x(self, x: float) -> Optional[EntropyBlock]:
        if not self._blocks or self.width() <= 0:
            return None
        idx = int((x / self.width()) * len(self._blocks))
        idx = max(0, min(len(self._blocks) - 1, idx))
        return self._blocks[idx]

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        w = self.width()
        h = self.height()
        painter.fillRect(0, 0, w, h, QColor("#181818"))

        if not self._blocks:
            painter.setPen(QColor("#888888"))
            painter.drawText(0, 0, w, h, Qt.AlignmentFlag.AlignCenter, "Загрузите прошивку для расчёта карты энтропии")
            return

        n = len(self._blocks)
        bw = w / n
        for i, blk in enumerate(self._blocks):
            frac = max(0.08, min(1.0, blk.entropy / 8.0))
            bar_h = (h - 4) * frac
            rect = QRectF(i * bw, h - 2 - bar_h, max(1.0, bw + 0.3), bar_h)
            painter.fillRect(rect, _entropy_color(blk.entropy))

        # Порог 7.2 (сжатие/шифрование)
        thresh_y = h - 2 - (h - 4) * (7.2 / 8.0)
        painter.setPen(QPen(QColor(239, 68, 68, 150), 1, Qt.PenStyle.DashLine))
        painter.drawLine(0, int(thresh_y), w, int(thresh_y))

        # Маркер текущего адреса
        if self._cursor_address is not None:
            for i, blk in enumerate(self._blocks):
                if blk.address <= self._cursor_address < blk.address + blk.size:
                    cx = int((i + 0.5) * bw)
                    painter.setPen(QPen(QColor("#ffffff"), 2))
                    painter.drawLine(cx, 0, cx, h)
                    break

        painter.setPen(QColor("#3c3c3c"))
        painter.drawRect(0, 0, w - 1, h - 1)

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            blk = self._block_at_x(event.position().x())
            if blk is not None:
                self.address_clicked.emit(blk.address)
        super().mousePressEvent(event)

    def event(self, ev) -> bool:
        if ev.type() == QEvent.Type.ToolTip and self._blocks:
            pos = ev.pos()
            blk = self._block_at_x(pos.x())
            if blk is not None:
                QToolTip.showText(
                    ev.globalPos(),
                    f"{blk.section} @ {blk.address_hex} ({blk.size} B)\n"
                    f"Энтропия: {blk.entropy:.2f} / 8.00 ({blk.classification})",
                    self,
                )
            return True
        return super().event(ev)


class HexEntropyWidget(QWidget):
    """Панель Hex-просмотра (постраничная) + карта энтропии по сегментам."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._inspector: Optional[BinaryInspector] = None
        self._seg_index: int = 0
        self._page_offset: int = 0
        self._page_size: int = 1024
        self._setup_ui()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(6)

        # Статус энтропии
        self.summary_label = QLabel("Прошивка не загружена")
        self.summary_label.setStyleSheet("color: #cccccc; font-size: 11px;")
        self.summary_label.setWordWrap(True)
        self.summary_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        layout.addWidget(self.summary_label)

        self.entropy_bar = EntropyBarWidget()
        self.entropy_bar.address_clicked.connect(self.goto_address)
        layout.addWidget(self.entropy_bar)

        legend = QLabel(
            "Энтропия:  "
            "<span style='color:#888;'>■ &lt;0.5 пусто</span>  "
            "<span style='color:#3b82f6;'>■ 0.5–3.5 таблицы/строки</span>  "
            "<span style='color:#22c55e;'>■ 3.5–6.2 код</span>  "
            "<span style='color:#f59e0b;'>■ 6.2–7.2 плотные данные</span>  "
            "<span style='color:#ef4444;'>■ ≥7.2 сжато/зашифровано</span>  "
            "<i>(клик по графику — переход)</i>"
        )
        legend.setStyleSheet("font-size: 10px; color: #aaa;")
        legend.setWordWrap(True)
        legend.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        layout.addWidget(legend)

        # Навигация по Hex (2 компактных ряда, чтобы не раздувать ширину панели)
        nav1 = QHBoxLayout()
        nav1.setSpacing(4)
        nav1.addWidget(QLabel("Сегм.:"))
        self.seg_combo = QComboBox()
        self.seg_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.seg_combo.setMinimumContentsLength(6)
        self.seg_combo.currentIndexChanged.connect(self._on_segment_changed)
        nav1.addWidget(self.seg_combo, 1)

        nav1.addWidget(QLabel("Адрес:"))
        self.addr_input = QLineEdit()
        self.addr_input.setPlaceholderText("0x0000")
        self.addr_input.setFixedWidth(82)
        self.addr_input.returnPressed.connect(self._on_goto_clicked)
        nav1.addWidget(self.addr_input)

        btn_go = QPushButton("Перейти")
        btn_go.setStyleSheet("padding: 2px 6px; font-size: 11px;")
        btn_go.clicked.connect(self._on_goto_clicked)
        nav1.addWidget(btn_go)
        layout.addLayout(nav1)

        nav2 = QHBoxLayout()
        nav2.setSpacing(4)
        self.page_size_combo = QComboBox()
        self.page_size_combo.addItem("1 КБ/стр", 1024)
        self.page_size_combo.addItem("4 КБ/стр", 4096)
        self.page_size_combo.currentIndexChanged.connect(self._on_page_size_changed)
        nav2.addWidget(self.page_size_combo)
        nav2.addStretch()

        self.btn_prev = QPushButton("◀")
        self.btn_prev.setFixedWidth(28)
        self.btn_prev.clicked.connect(lambda: self._step_page(-1))
        self.page_label = QLabel("0 / 0")
        self.btn_next = QPushButton("▶")
        self.btn_next.setFixedWidth(28)
        self.btn_next.clicked.connect(lambda: self._step_page(1))
        nav2.addWidget(self.btn_prev)
        nav2.addWidget(self.page_label)
        nav2.addWidget(self.btn_next)
        layout.addLayout(nav2)

        self.hex_view = QPlainTextEdit()
        self.hex_view.setReadOnly(True)
        self.hex_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        mono = QFont("Consolas", 10)
        mono.setStyleHint(QFont.StyleHint.Monospace)
        self.hex_view.setFont(mono)
        layout.addWidget(self.hex_view, stretch=1)

    def set_inspector(self, inspector: Optional[BinaryInspector]) -> None:
        self._inspector = inspector
        self.seg_combo.blockSignals(True)
        self.seg_combo.clear()
        self._seg_index = 0
        self._page_offset = 0

        if inspector is None or not inspector.segments:
            self.seg_combo.blockSignals(False)
            self.entropy_bar.set_blocks([])
            self.summary_label.setText("Прошивка не загружена")
            self.hex_view.clear()
            self.page_label.setText("0 / 0")
            return

        for name, start, raw in inspector.segments:
            self.seg_combo.addItem(f"{name} (0x{start:04X}, {len(raw)} B)")
        self.seg_combo.blockSignals(False)
        self._entropy_cache = inspector.compute_entropy()
        self._on_segment_changed(0)

    def _on_segment_changed(self, idx: int) -> None:
        if self._inspector is None or idx < 0 or idx >= len(self._inspector.segments):
            return
        self._seg_index = idx
        self._page_offset = 0
        seg_name, start, raw = self._inspector.segments[idx]
        end_addr = start + len(raw)
        ent = getattr(self, "_entropy_cache", None) or self._inspector.compute_entropy()
        seg_blocks = [b for b in ent["blocks"] if b.section == seg_name and start <= b.address < end_addr]
        self.entropy_bar.set_blocks(seg_blocks)
        seg_meta = ent["segments"][idx] if idx < len(ent["segments"]) else {
            "avg_entropy": 0.0, "max_entropy": 0.0, "high_entropy_percent": 0.0, "likely_packed_or_encrypted": False
        }
        warn = ""
        if seg_meta.get("likely_packed_or_encrypted"):
            warn = (
                f"  |  <b style='color:#ef4444;'>⚠ Высокая энтропия "
                f"({seg_meta.get('high_entropy_percent', 0):.0f}%) — возможно сжатие/шифрование!</b>"
            )
        self.summary_label.setText(
            f"Сегмент <b>{seg_name}</b>: 0x{start:04X}–0x{end_addr:04X} ({len(raw)} байт)  |  "
            f"Средняя H: <b>{seg_meta['avg_entropy']:.2f}</b>  |  Макс H: <b>{seg_meta['max_entropy']:.2f}</b>  |  "
            f"Блок: {ent['block_size']} B{warn}"
        )
        self._render_page()

    def _on_page_size_changed(self) -> None:
        self._page_size = int(self.page_size_combo.currentData() or 1024)
        self._page_offset = (self._page_offset // self._page_size) * self._page_size
        self._render_page()

    def _step_page(self, delta: int) -> None:
        if self._inspector is None or not self._inspector.segments:
            return
        _, _, raw = self._inspector.segments[self._seg_index]
        new_off = self._page_offset + delta * self._page_size
        new_off = max(0, min(max(0, len(raw) - 1), new_off))
        self._page_offset = (new_off // self._page_size) * self._page_size
        self._render_page()

    def _on_goto_clicked(self) -> None:
        raw = self.addr_input.text().strip()
        if not raw:
            return
        try:
            addr = int(raw, 16) if raw.lower().startswith("0x") else int(raw, 0)
        except ValueError:
            try:
                addr = int(raw, 16)
            except ValueError:
                return
        self.goto_address(addr)

    def goto_address(self, address: int) -> bool:
        if self._inspector is None:
            return False
        for idx, (_, start, raw) in enumerate(self._inspector.segments):
            if start <= address < start + len(raw):
                if idx != self._seg_index:
                    self.seg_combo.blockSignals(True)
                    self.seg_combo.setCurrentIndex(idx)
                    self.seg_combo.blockSignals(False)
                    self._on_segment_changed(idx)
                rel = address - start
                self._page_offset = (rel // self._page_size) * self._page_size
                self.addr_input.setText(f"0x{address:04X}")
                self._render_page(highlight_addr=address)
                return True
        return False

    def _render_page(self, highlight_addr: Optional[int] = None) -> None:
        if self._inspector is None or not self._inspector.segments:
            return
        _, start, raw = self._inspector.segments[self._seg_index]
        size = len(raw)
        if size == 0:
            self.hex_view.clear()
            self.page_label.setText("0 / 0")
            return
        start_addr = start + self._page_offset
        chunk_len = min(self._page_size, size - self._page_offset)
        width = 8 if (start + size) > 0xFFFF else 4
        text = self._inspector.format_hex_dump(start_addr, length=chunk_len, bytes_per_line=16)
        self.hex_view.setPlainText(text)
        total_pages = max(1, (size + self._page_size - 1) // self._page_size)
        cur_page = (self._page_offset // self._page_size) + 1
        self.page_label.setText(f"{cur_page} / {total_pages}")
        self.btn_prev.setEnabled(cur_page > 1)
        self.btn_next.setEnabled(cur_page < total_pages)
        self.entropy_bar.set_cursor_address(highlight_addr if highlight_addr is not None else start_addr)

        if highlight_addr is not None and start_addr <= highlight_addr < start_addr + chunk_len:
            line_idx = (highlight_addr - start_addr) // 16
            block = self.hex_view.document().findBlockByNumber(line_idx)
            if block.isValid():
                cur = QTextCursor(block)
                cur.select(QTextCursor.SelectionType.LineUnderCursor)
                self.hex_view.setTextCursor(cur)
                self.hex_view.centerCursor()
        else:
            self.addr_input.setText(f"0x{start_addr:0{width}X}")
