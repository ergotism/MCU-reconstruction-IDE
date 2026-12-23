"""Small, sampled code overview for ASM/C++ editors; never copies the document.

Painting is bounded by widget height, not firmware size. Click/drag to jump to a
line; the translucent band marks the currently visible part of the document.
"""
from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QWidget


class CodeOverview(QWidget):
    def __init__(self, editor, parent=None):
        super().__init__(parent)
        self.editor = editor
        self.setFixedWidth(54)
        self.setToolTip("Обзор всего файла: щёлкните или перетащите для перехода")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(120)
        self._timer.timeout.connect(self.update)
        editor.document().contentsChanged.connect(self._timer.start)
        editor.verticalScrollBar().valueChanged.connect(self.update)
        editor.cursorPositionChanged.connect(self.update)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor("#151d2a"))
        doc = self.editor.document()
        count = max(1, doc.blockCount())
        height = max(1, self.height() - 1)
        # One sample for each 2 px. Never iterate over the entire firmware.
        samples = min(count, max(1, height // 2))
        painter.setPen(QPen(QColor("#63748a"), 1))
        for sample in range(samples):
            idx = min(count - 1, sample * count // samples)
            block = doc.findBlockByNumber(idx)
            if not block.isValid():
                continue
            text = block.text().strip()
            if not text:
                continue
            y = int(idx * height / count)
            width = min(47, max(4, len(text) // 3))
            painter.drawLine(3, y, 3 + width, y)
        first = self.editor.firstVisibleBlock().blockNumber()
        visible = max(1, self.editor.viewport().height() // max(1, self.editor.fontMetrics().lineSpacing()))
        top = int(max(0, first) * height / count)
        bottom = max(top + 4, int((first + visible) * height / count))
        painter.fillRect(0, top, self.width(), min(self.height() - top, bottom - top), QColor(69, 160, 255, 65))
        painter.setPen(QColor("#45a0ff"))
        painter.drawLine(0, top, self.width() - 1, top)
        painter.end()

    def _jump(self, y: float) -> None:
        count = self.editor.document().blockCount()
        line = 1 + min(count - 1, max(0, int(y * count / max(1, self.height()))))
        self.editor.goto_line(line)
        self.editor.setFocus()

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self._jump(event.position().y())

    def mouseMoveEvent(self, event):
        if event.buttons() & Qt.MouseButton.LeftButton:
            self._jump(event.position().y())
