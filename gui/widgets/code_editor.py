# gui/widgets/code_editor.py
"""
Улучшенный редактор кода для ASM и C/C++:
- номера строк и визуальные маркеры закладок (Ctrl+B);
- подсветка текущей строки (в т.ч. мягкая в режиме Overlay/Read-Only);
- подсветка всех вхождений слова под курсором (в видимой области — быстро на Mega 2560);
- подсветка парных скобок () {} [];
- переключение строкового комментария (Ctrl+/);
- масштабирование шрифта (Ctrl+Колесо мыши);
- Ctrl+Click / F12 -> сигнал goto_requested(token);
- в Read-Only режиме (overlay) — одиночные клавиши N, ;, :, X, P -> overlay_shortcut_requested(key);
- встроенная панель поиска и замены FindReplaceBar (Ctrl+F / Ctrl+H / Esc).
"""

from __future__ import annotations

import re
import sys
from typing import Optional, Set

from PySide6.QtCore import QRect, QRegularExpression, QSize, Qt, QTimer, Signal
from PySide6.QtGui import (
    QColor,
    QFont,
    QKeyEvent,
    QKeySequence,
    QMouseEvent,
    QPainter,
    QTextCharFormat,
    QTextCursor,
    QTextDocument,
    QTextFormat,
    QWheelEvent,
)
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from gui.theme_manager import get_editor_palette

_WORD_RE = re.compile(r"[A-Za-z_0-9]+")
_BRACKET_PAIRS = {"(": ")", "[": "]", "{": "}"}
_BRACKET_REV = {v: k for k, v in _BRACKET_PAIRS.items()}
_MAX_HIGHLIGHT_MATCHES = 200
_MIN_FONT_PT = 7
_MAX_FONT_PT = 24


class LineNumberArea(QWidget):
    def __init__(self, editor: "CodeEditor"):
        super().__init__(editor)
        self.editor = editor

    def sizeHint(self) -> QSize:
        return QSize(self.editor.line_number_area_width(), 0)

    def paintEvent(self, event) -> None:
        self.editor.lineNumberAreaPaintEvent(event)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.editor.toggle_bookmark_at_y(int(event.position().y()))
        super().mousePressEvent(event)


class FindReplaceBar(QWidget):
    """Компактная панель поиска и замены, привязываемая к CodeEditor."""

    closed = Signal()

    def __init__(self, editor: "CodeEditor", parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.editor = editor
        self._replace_visible = False

        root = QVBoxLayout(self)
        root.setContentsMargins(4, 3, 4, 3)
        root.setSpacing(3)

        find_row = QHBoxLayout()
        find_row.setContentsMargins(0, 0, 0, 0)
        find_row.setSpacing(4)

        self.find_input = QLineEdit()
        self.find_input.setPlaceholderText("Найти...")
        self.find_input.returnPressed.connect(self.find_next)
        self.find_input.textChanged.connect(self._on_query_changed)
        find_row.addWidget(self.find_input, stretch=1)

        self.chk_case = QCheckBox("Aa")
        self.chk_case.setToolTip("Учитывать регистр")
        self.chk_case.toggled.connect(self._on_query_changed)
        find_row.addWidget(self.chk_case)

        self.chk_regex = QCheckBox(".*")
        self.chk_regex.setToolTip("Регулярное выражение")
        self.chk_regex.toggled.connect(self._on_query_changed)
        find_row.addWidget(self.chk_regex)

        self.lbl_count = QLabel("")
        self.lbl_count.setMinimumWidth(48)
        self.lbl_count.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_count.setStyleSheet("font-size: 11px;")
        find_row.addWidget(self.lbl_count)

        btn_prev = QPushButton("▲")
        btn_prev.setFixedWidth(26)
        btn_prev.setToolTip("Предыдущее (Shift+Enter)")
        btn_prev.clicked.connect(self.find_prev)
        find_row.addWidget(btn_prev)

        btn_next = QPushButton("▼")
        btn_next.setFixedWidth(26)
        btn_next.setToolTip("Следующее (Enter)")
        btn_next.clicked.connect(self.find_next)
        find_row.addWidget(btn_next)

        btn_close = QPushButton("✕")
        btn_close.setFixedWidth(24)
        btn_close.setToolTip("Закрыть (Esc)")
        btn_close.clicked.connect(self.hide_bar)
        find_row.addWidget(btn_close)

        root.addLayout(find_row)

        self.replace_container = QWidget()
        rep_row = QHBoxLayout(self.replace_container)
        rep_row.setContentsMargins(0, 0, 0, 0)
        rep_row.setSpacing(4)

        self.replace_input = QLineEdit()
        self.replace_input.setPlaceholderText("Заменить на...")
        self.replace_input.returnPressed.connect(self.replace_one)
        rep_row.addWidget(self.replace_input, stretch=1)

        self.btn_replace = QPushButton("Заменить")
        self.btn_replace.clicked.connect(self.replace_one)
        rep_row.addWidget(self.btn_replace)

        self.btn_replace_all = QPushButton("Заменить все")
        self.btn_replace_all.clicked.connect(self.replace_all)
        rep_row.addWidget(self.btn_replace_all)

        self.replace_container.setVisible(False)
        root.addWidget(self.replace_container)
        self.setVisible(False)

    def open_bar(self, *, replace: bool = False) -> None:
        self._replace_visible = bool(replace)
        ro = self.editor.isReadOnly()
        self.replace_container.setVisible(self._replace_visible)
        self.replace_input.setEnabled(not ro)
        self.btn_replace.setEnabled(not ro)
        self.btn_replace_all.setEnabled(not ro)
        self.replace_input.setPlaceholderText(
            "Замена отключена в режиме чтения (Overlay)" if ro else "Заменить на..."
        )
        sel = self.editor.textCursor().selectedText().replace("\u2029", "\n")
        if sel and "\n" not in sel and len(sel) <= 80:
            self.find_input.setText(sel)
        self.setVisible(True)
        self.find_input.setFocus()
        self.find_input.selectAll()
        self._update_count()

    def hide_bar(self) -> None:
        self.setVisible(False)
        self.editor.setFocus()
        self.closed.emit()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_Escape:
            self.hide_bar()
            return
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and (
            event.modifiers() & Qt.KeyboardModifier.ShiftModifier
        ):
            self.find_prev()
            return
        super().keyPressEvent(event)

    def _find_flags(self, backward: bool = False) -> QTextDocument.FindFlag:
        flags = QTextDocument.FindFlag(0)
        if backward:
            flags |= QTextDocument.FindFlag.FindBackward
        if self.chk_case.isChecked():
            flags |= QTextDocument.FindFlag.FindCaseSensitively
        return flags

    def _on_query_changed(self) -> None:
        self._update_count()

    def _update_count(self) -> None:
        query = self.find_input.text()
        if not query:
            self.lbl_count.setText("")
            return
        doc = self.editor.document()
        flags = self._find_flags(backward=False)
        count = 0
        cursor = QTextCursor(doc)
        if self.chk_regex.isChecked():
            rx = QRegularExpression(query)
            if not self.chk_case.isChecked():
                rx.setPatternOptions(QRegularExpression.PatternOption.CaseInsensitiveOption)
            if not rx.isValid():
                self.lbl_count.setText("err")
                return
            while count < 9999:
                cursor = doc.find(rx, cursor, flags)
                if cursor.isNull():
                    break
                if cursor.selectedText() == "":
                    cursor.movePosition(QTextCursor.MoveOperation.NextCharacter)
                    continue
                count += 1
        else:
            while count < 9999:
                cursor = doc.find(query, cursor, flags)
                if cursor.isNull():
                    break
                count += 1
        self.lbl_count.setText(f"{count}+" if count >= 9999 else str(count))

    def _find(self, backward: bool) -> bool:
        query = self.find_input.text()
        if not query:
            return False
        flags = self._find_flags(backward=backward)
        found = False
        if self.chk_regex.isChecked():
            rx = QRegularExpression(query)
            if not self.chk_case.isChecked():
                rx.setPatternOptions(QRegularExpression.PatternOption.CaseInsensitiveOption)
            if not rx.isValid():
                return False
            found = self.editor.find(rx, flags)
            if not found:
                cur = self.editor.textCursor()
                cur.movePosition(
                    QTextCursor.MoveOperation.End if backward else QTextCursor.MoveOperation.Start
                )
                self.editor.setTextCursor(cur)
                found = self.editor.find(rx, flags)
        else:
            found = self.editor.find(query, flags)
            if not found:
                cur = self.editor.textCursor()
                cur.movePosition(
                    QTextCursor.MoveOperation.End if backward else QTextCursor.MoveOperation.Start
                )
                self.editor.setTextCursor(cur)
                found = self.editor.find(query, flags)
        if found:
            self.editor.centerCursor()
        return found

    def find_next(self) -> bool:
        return self._find(backward=False)

    def find_prev(self) -> bool:
        return self._find(backward=True)

    def replace_one(self) -> bool:
        if self.editor.isReadOnly():
            return False
        query = self.find_input.text()
        if not query:
            return False
        rep = self.replace_input.text()
        cur = self.editor.textCursor()
        if cur.hasSelection():
            sel = cur.selectedText()
            matched = False
            if self.chk_regex.isChecked():
                rx_flags = 0 if self.chk_case.isChecked() else re.IGNORECASE
                try:
                    matched = re.fullmatch(query, sel, flags=rx_flags) is not None
                except re.error:
                    return False
            else:
                matched = sel == query if self.chk_case.isChecked() else sel.lower() == query.lower()
            if matched:
                cur.insertText(rep)
                self._update_count()
                self.find_next()
                return True
        return self.find_next()

    def replace_all(self) -> int:
        if self.editor.isReadOnly():
            return 0
        query = self.find_input.text()
        if not query:
            return 0
        rep = self.replace_input.text()
        text = self.editor.toPlainText()
        flags = 0 if self.chk_case.isChecked() else re.IGNORECASE
        if self.chk_regex.isChecked():
            try:
                new_text, n = re.subn(query, rep, text, flags=flags)
            except re.error:
                return 0
        else:
            new_text, n = re.subn(re.escape(query), lambda _m: rep, text, flags=flags)
        if n > 0:
            cur = self.editor.textCursor()
            pos = cur.position()
            cur.beginEditBlock()
            cur.select(QTextCursor.SelectionType.Document)
            cur.insertText(new_text)
            cur.endEditBlock()
            cur.setPosition(min(pos, len(new_text)))
            self.editor.setTextCursor(cur)
        self._update_count()
        return n


class CodeEditor(QPlainTextEdit):
    """Моноширинный редактор с навигацией, закладками, подсветкой вхождений и скобок."""

    find_requested = Signal(bool)            # replace
    goto_dialog_requested = Signal()         # Ctrl+G
    goto_requested = Signal(str)             # Ctrl+Click / F12 -> token
    overlay_shortcut_requested = Signal(str) # "N", ";", ":", "X", "P", "Enter"
    bookmark_toggled = Signal(int)           # 1-based line number

    def __init__(self, parent=None, theme_name: str = "dark", comment_prefix: str = "//"):
        super().__init__(parent)
        self.comment_prefix = comment_prefix
        self.line_number_area = LineNumberArea(self)
        self._bookmarks: Set[int] = set()  # 0-based block numbers
        self._line_color = QColor("#1A202C")
        self._gutter_bg = QColor("#0C0F14")
        self._gutter_fg = QColor("#64748B")
        self._word_hl_color = QColor(56, 139, 253, 55)
        self._bracket_hl_color = QColor(227, 179, 65, 95)
        self._bookmark_color = QColor("#38BDF8")

        font_family = "Consolas" if sys.platform == "win32" else "Monospace"
        font = QFont(font_family, 10)
        font.setStyleHint(QFont.StyleHint.Monospace)
        self.setFont(font)

        self._hl_timer = QTimer(self)
        self._hl_timer.setSingleShot(True)
        self._hl_timer.setInterval(60)
        self._hl_timer.timeout.connect(self._update_extra_selections)

        self.blockCountChanged.connect(self.update_line_number_area_width)
        self.updateRequest.connect(self.update_line_number_area)
        self.cursorPositionChanged.connect(self.highlight_current_line)

        self.update_line_number_area_width(0)
        self.apply_theme(theme_name)

    def apply_theme(self, theme_name: str = "dark") -> None:
        """Обновляет цвета редактора, подсветки текущей строки и поля номеров строк."""
        pal = get_editor_palette(theme_name)
        self._line_color = QColor(pal["editor_line"])
        self._gutter_bg = QColor(pal["gutter_bg"])
        self._gutter_fg = QColor(pal["gutter_fg"])
        is_light = theme_name == "light"
        self._word_hl_color = QColor(37, 99, 235, 38) if is_light else QColor(56, 139, 253, 60)
        self._bracket_hl_color = QColor(217, 119, 6, 60) if is_light else QColor(227, 179, 65, 95)
        self._bookmark_color = QColor(pal.get("hl_label", "#38BDF8"))
        self.setStyleSheet(
            f"QPlainTextEdit {{"
            f" background-color: {pal['editor_bg']};"
            f" color: {pal['editor_fg']};"
            f" border: 1px solid {pal['border']};"
            f" selection-background-color: {pal['editor_sel']};"
            f"}}"
        )
        self._update_extra_selections()
        self.line_number_area.update()

    def set_bookmarks(self, line_numbers_1based: Set[int]) -> None:
        self._bookmarks = {max(0, int(n) - 1) for n in line_numbers_1based}
        self.line_number_area.update()

    def toggle_bookmark_at_line(self, line_1based: Optional[int] = None) -> None:
        blk = (int(line_1based) - 1) if line_1based is not None else self.textCursor().blockNumber()
        if blk < 0:
            return
        if blk in self._bookmarks:
            self._bookmarks.remove(blk)
        else:
            self._bookmarks.add(blk)
        self.line_number_area.update()
        self.bookmark_toggled.emit(blk + 1)

    def toggle_bookmark_at_y(self, y: int) -> None:
        cur = self.cursorForPosition(self.viewport().rect().topLeft())
        block = self.firstVisibleBlock()
        top = self.blockBoundingGeometry(block).translated(self.contentOffset()).top()
        while block.isValid():
            bottom = top + self.blockBoundingRect(block).height()
            if top <= y <= bottom:
                self.toggle_bookmark_at_line(block.blockNumber() + 1)
                return
            block = block.next()
            top = bottom
        _ = cur

    def goto_line(self, line_1based: int) -> None:
        """Плавно переводит курсор на указанную 1-based строку и центрирует её."""
        blk_idx = max(0, min(self.blockCount() - 1, int(line_1based) - 1))
        block = self.document().findBlockByNumber(blk_idx)
        if block.isValid():
            cur = QTextCursor(block)
            self.setTextCursor(cur)
            self.centerCursor()

    def word_under_cursor(self, cursor: Optional[QTextCursor] = None) -> str:
        cur = QTextCursor(cursor or self.textCursor())
        if cur.hasSelection():
            sel = cur.selectedText().strip()
            if sel and "\u2029" not in sel and len(sel) <= 80:
                return sel
        text = cur.block().text()
        col = cur.positionInBlock()
        for m in _WORD_RE.finditer(text):
            if m.start() <= col <= m.end():
                return m.group(0)
        return ""

    def toggle_comment(self) -> None:
        """Комментирует/раскомментирует текущую строку или выделенный блок."""
        if self.isReadOnly():
            return
        prefix = self.comment_prefix
        cur = self.textCursor()
        doc = self.document()
        start_blk = doc.findBlock(cur.selectionStart()).blockNumber()
        end_pos = cur.selectionEnd()
        end_blk = doc.findBlock(end_pos).blockNumber()
        if end_pos > cur.selectionStart() and doc.findBlock(end_pos).position() == end_pos:
            end_blk = max(start_blk, end_blk - 1)

        blocks = [doc.findBlockByNumber(i) for i in range(start_blk, end_blk + 1)]
        non_empty = [b for b in blocks if b.text().strip()]
        if not non_empty:
            return
        all_commented = all(b.text().lstrip().startswith(prefix) for b in non_empty)

        cur.beginEditBlock()
        for b in blocks:
            txt = b.text()
            if not txt.strip():
                continue
            lead = len(txt) - len(txt.lstrip())
            bc = QTextCursor(b)
            bc.setPosition(b.position() + lead)
            if all_commented:
                rem = len(prefix) + (1 if txt[lead + len(prefix) : lead + len(prefix) + 1] == " " else 0)
                bc.setPosition(b.position() + lead + rem, QTextCursor.MoveMode.KeepAnchor)
                bc.removeSelectedText()
            else:
                bc.insertText(prefix + " ")
        cur.endEditBlock()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        mods = event.modifiers()
        key = event.key()
        if event.matches(QKeySequence.StandardKey.Find):
            self.find_requested.emit(False)
            return
        if (mods & Qt.KeyboardModifier.ControlModifier) and key == Qt.Key.Key_H:
            self.find_requested.emit(True)
            return
        if (mods & Qt.KeyboardModifier.ControlModifier) and key == Qt.Key.Key_G:
            self.goto_dialog_requested.emit()
            return
        if (mods & Qt.KeyboardModifier.ControlModifier) and key == Qt.Key.Key_Slash:
            self.toggle_comment()
            return
        if (mods & Qt.KeyboardModifier.ControlModifier) and key == Qt.Key.Key_B:
            self.toggle_bookmark_at_line()
            return
        if key == Qt.Key.Key_F12:
            tok = self.word_under_cursor()
            if tok:
                self.goto_requested.emit(tok)
            return

        # В режиме Overlay (Read-Only) работают быстрые одноклавишные команды (как в IDA)
        if self.isReadOnly() and mods in (Qt.KeyboardModifier.NoModifier, Qt.KeyboardModifier.ShiftModifier):
            ch = event.text()
            if key == Qt.Key.Key_N or ch in ("n", "N", "т", "Т"):
                self.overlay_shortcut_requested.emit("N")
                return
            if key == Qt.Key.Key_X or ch in ("x", "X", "ч", "Ч"):
                self.overlay_shortcut_requested.emit("X")
                return
            if key == Qt.Key.Key_P or ch in ("p", "P", "з", "З"):
                self.overlay_shortcut_requested.emit("P")
                return
            if ch == ";":
                self.overlay_shortcut_requested.emit(";")
                return
            if ch == ":":
                self.overlay_shortcut_requested.emit(":")
                return
            if key in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                tok = self.word_under_cursor()
                if tok:
                    self.goto_requested.emit(tok)
                return

        super().keyPressEvent(event)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        if (
            event.button() == Qt.MouseButton.LeftButton
            and (event.modifiers() & Qt.KeyboardModifier.ControlModifier)
        ):
            cur = self.cursorForPosition(event.position().toPoint())
            tok = self.word_under_cursor(cur)
            if tok:
                self.goto_requested.emit(tok)
                return
        super().mouseReleaseEvent(event)

    def wheelEvent(self, event: QWheelEvent) -> None:
        if event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            delta = event.angleDelta().y()
            f = self.font()
            pt = f.pointSize() if f.pointSize() > 0 else 10
            if delta > 0 and pt < _MAX_FONT_PT:
                f.setPointSize(pt + 1)
                self.setFont(f)
                self.update_line_number_area_width(0)
            elif delta < 0 and pt > _MIN_FONT_PT:
                f.setPointSize(pt - 1)
                self.setFont(f)
                self.update_line_number_area_width(0)
            event.accept()
            return
        super().wheelEvent(event)

    def line_number_area_width(self) -> int:
        digits = 1
        m = max(1, self.blockCount())
        while m >= 10:
            m //= 10
            digits += 1
        return 22 + self.fontMetrics().horizontalAdvance("9") * digits

    def update_line_number_area_width(self, _) -> None:
        self.setViewportMargins(self.line_number_area_width(), 0, 0, 0)

    def update_line_number_area(self, rect, dy: int) -> None:
        if dy:
            self.line_number_area.scroll(0, dy)
            self._hl_timer.start()
        else:
            self.line_number_area.update(0, rect.y(), self.line_number_area.width(), rect.height())
        if rect.contains(self.viewport().rect()):
            self.update_line_number_area_width(0)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        cr = self.contentsRect()
        self.line_number_area.setGeometry(
            QRect(cr.left(), cr.top(), self.line_number_area_width(), cr.height())
        )

    def highlight_current_line(self) -> None:
        self._hl_timer.start()

    def _find_matching_bracket(self, cur: QTextCursor) -> Optional[tuple[int, int]]:
        doc = self.document()
        pos = cur.position()
        total = doc.characterCount()
        candidates = []
        if pos < total:
            candidates.append(pos)
        if pos > 0:
            candidates.append(pos - 1)
        for p in candidates:
            ch = doc.characterAt(p)
            if ch in _BRACKET_PAIRS:
                target = _BRACKET_PAIRS[ch]
                depth = 0
                limit = min(total, p + 4000)
                for q in range(p, limit):
                    cq = doc.characterAt(q)
                    if cq == ch:
                        depth += 1
                    elif cq == target:
                        depth -= 1
                        if depth == 0:
                            return p, q
            elif ch in _BRACKET_REV:
                target = _BRACKET_REV[ch]
                depth = 0
                limit = max(-1, p - 4000)
                for q in range(p, limit, -1):
                    cq = doc.characterAt(q)
                    if cq == ch:
                        depth += 1
                    elif cq == target:
                        depth -= 1
                        if depth == 0:
                            return p, q
        return None

    def _update_extra_selections(self) -> None:
        extra_selections: list[QTextEdit.ExtraSelection] = []
        cur = self.textCursor()

        # 1. Текущая строка (включая Read-Only / overlay — мягче)
        line_sel = QTextEdit.ExtraSelection()
        bg = QColor(self._line_color)
        if self.isReadOnly():
            bg.setAlpha(150)
        line_sel.format.setBackground(bg)
        line_sel.format.setProperty(QTextFormat.Property.FullWidthSelection, True)
        line_sel.cursor = QTextCursor(cur)
        line_sel.cursor.clearSelection()
        extra_selections.append(line_sel)

        # 2. Подсветка парных скобок
        pair = self._find_matching_bracket(cur)
        if pair is not None:
            bfmt = QTextCharFormat()
            bfmt.setBackground(self._bracket_hl_color)
            bfmt.setFontWeight(QFont.Weight.Bold)
            for bp in pair:
                bc = QTextCursor(self.document())
                bc.setPosition(bp)
                bc.setPosition(bp + 1, QTextCursor.MoveMode.KeepAnchor)
                es = QTextEdit.ExtraSelection()
                es.format = bfmt
                es.cursor = bc
                extra_selections.append(es)

        # 3. Подсветка всех вхождений слова под курсором (только в видимом окне)
        word = self.word_under_cursor(cur)
        if word and len(word) >= 2 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*|0x[0-9a-fA-F]+", word):
            wfmt = QTextCharFormat()
            wfmt.setBackground(self._word_hl_color)
            pat = re.compile(rf"\b{re.escape(word)}\b")
            block = self.firstVisibleBlock()
            top = self.blockBoundingGeometry(block).translated(self.contentOffset()).top()
            vp_bottom = self.viewport().rect().bottom()
            hits = 0
            while block.isValid() and top <= vp_bottom and hits < _MAX_HIGHLIGHT_MATCHES:
                if block.isVisible():
                    btext = block.text()
                    bpos = block.position()
                    for m in pat.finditer(btext):
                        wc = QTextCursor(self.document())
                        wc.setPosition(bpos + m.start())
                        wc.setPosition(bpos + m.end(), QTextCursor.MoveMode.KeepAnchor)
                        es = QTextEdit.ExtraSelection()
                        es.format = wfmt
                        es.cursor = wc
                        extra_selections.append(es)
                        hits += 1
                        if hits >= _MAX_HIGHLIGHT_MATCHES:
                            break
                top += self.blockBoundingRect(block).height()
                block = block.next()

        self.setExtraSelections(extra_selections)

    def lineNumberAreaPaintEvent(self, event) -> None:
        painter = QPainter(self.line_number_area)
        painter.fillRect(event.rect(), self._gutter_bg)

        block = self.firstVisibleBlock()
        block_number = block.blockNumber()
        top = self.blockBoundingGeometry(block).translated(self.contentOffset()).top()
        bottom = top + self.blockBoundingRect(block).height()
        fh = self.fontMetrics().height()

        while block.isValid() and top <= event.rect().bottom():
            if block.isVisible() and bottom >= event.rect().top():
                if block_number in self._bookmarks:
                    painter.setBrush(self._bookmark_color)
                    painter.setPen(Qt.PenStyle.NoPen)
                    r = max(4, min(7, fh // 2 - 1))
                    painter.drawEllipse(3, int(top + (fh - r) / 2), r, r)
                painter.setPen(self._gutter_fg)
                painter.drawText(
                    10,
                    int(top),
                    self.line_number_area.width() - 15,
                    fh,
                    Qt.AlignmentFlag.AlignRight,
                    str(block_number + 1),
                )

            block = block.next()
            top = bottom
            bottom = top + self.blockBoundingRect(block).height()
            block_number += 1
