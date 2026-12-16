# gui/highlighters.py
import re
from PySide6.QtGui import QColor, QFont, QSyntaxHighlighter, QTextCharFormat

from gui.theme_manager import get_editor_palette


class AsmHighlighter(QSyntaxHighlighter):
    def __init__(self, parent=None, theme_name: str = "dark"):
        super().__init__(parent)
        self.rules: list[tuple[re.Pattern, QTextCharFormat]] = []
        self.set_theme(theme_name)

    def set_theme(self, theme_name: str = "dark") -> None:
        pal = get_editor_palette(theme_name)
        self.rules = []

        keyword_fmt = QTextCharFormat()
        keyword_fmt.setForeground(QColor(pal["hl_mnemonic"]))
        keyword_fmt.setFontWeight(QFont.Weight.Bold)
        mnemonics = (
            r"\b(jmp|rjmp|ijmp|eijmp|call|rcall|icall|eicall|ret|reti|"
            r"eor|clr|ser|tst|and|andi|or|ori|com|neg|lsl|lsr|rol|ror|asr|swap|"
            r"ldi|lds|sts|ld|ldd|st|std|lpm|elpm|spm|out|in|mov|movw|push|pop|"
            r"add|adc|adiw|sub|subi|sbc|sbci|sbiw|inc|dec|mul|muls|mulsu|cp|cpc|cpi|"
            r"nop|sleep|wdr|break|cli|sei|sec|clc|sen|cln|sez|clz|bst|bld|"
            r"brne|breq|brcs|brcc|brsh|brlo|brmi|brpl|brge|brlt|brhs|brhc|"
            r"brts|brtc|brvs|brvc|brie|brid|brbs|brbc|"
            r"sbi|cbi|sbic|sbis|sbrc|sbrs|cpse)\b"
        )
        self.rules.append((re.compile(mnemonics, re.IGNORECASE), keyword_fmt))

        reg_fmt = QTextCharFormat()
        reg_fmt.setForeground(QColor(pal["hl_register"]))
        self.rules.append(
            (re.compile(r"\b(r3[01]|r[12][0-9]|r[0-9]|X|Y|Z|SP|SREG)\b", re.IGNORECASE), reg_fmt)
        )

        label_fmt = QTextCharFormat()
        label_fmt.setForeground(QColor(pal["hl_label"]))
        label_fmt.setFontWeight(QFont.Weight.Bold)
        self.rules.append((re.compile(r"^[a-zA-Z_.][a-zA-Z0-9_.]*:"), label_fmt))

        num_fmt = QTextCharFormat()
        num_fmt.setForeground(QColor(pal["hl_number"]))
        self.rules.append((re.compile(r"\b(0x[0-9a-fA-F]+|0b[01]+|[0-9]+)\b"), num_fmt))

        dir_fmt = QTextCharFormat()
        dir_fmt.setForeground(QColor(pal["hl_directive"]))
        self.rules.append((re.compile(r"(?<!\w)\.[a-zA-Z_][a-zA-Z0-9_]*"), dir_fmt))

        # Комментарии всегда последними, чтобы перекрывать токены внутри них
        self.comment_fmt = QTextCharFormat()
        self.comment_fmt.setForeground(QColor(pal["hl_comment"]))
        self.comment_fmt.setFontItalic(True)
        self.rules.append((re.compile(r"/\*.*?\*/"), self.comment_fmt))
        self.rules.append((re.compile(r";[^\n]*"), self.comment_fmt))

        # Выделяем теги слоёв AnalysisDB внутри комментариев
        tag_user = QTextCharFormat()
        tag_user.setForeground(QColor(pal.get("term_ok", "#4ADE80")))
        tag_user.setFontWeight(QFont.Weight.Bold)
        self.rules.append((re.compile(r"\[USER(?:\s+RENAME)?\]"), tag_user))

        tag_auto = QTextCharFormat()
        tag_auto.setForeground(QColor(pal.get("hl_label", "#38BDF8")))
        tag_auto.setFontWeight(QFont.Weight.Bold)
        self.rules.append((re.compile(r"\[AUTO(?:\s+RENAME)?\]"), tag_auto))

        tag_ai = QTextCharFormat()
        tag_ai.setForeground(QColor(pal.get("hl_directive", "#C084FC")))
        tag_ai.setFontWeight(QFont.Weight.Bold)
        self.rules.append((re.compile(r"\[(?:AI|IMPORTED)(?:\s+RENAME)?\]"), tag_ai))

        tag_meta = QTextCharFormat()
        tag_meta.setForeground(QColor(pal.get("hl_number", "#FBBF24")))
        tag_meta.setFontWeight(QFont.Weight.Bold)
        self.rules.append((re.compile(r"\[(?:PROTO|TAGS)\]"), tag_meta))

        self.rehighlight()

    def highlightBlock(self, text: str):
        for pattern, fmt in self.rules:
            for match in pattern.finditer(text):
                start, end = match.span()
                self.setFormat(start, end - start, fmt)


class CppHighlighter(QSyntaxHighlighter):
    def __init__(self, parent=None, theme_name: str = "dark"):
        super().__init__(parent)
        self.rules: list[tuple[re.Pattern, QTextCharFormat]] = []
        self.comment_fmt = QTextCharFormat()
        self.warn_fmt = QTextCharFormat()
        self._block_comment_start = re.compile(r"/\*")
        self._block_comment_end = re.compile(r"\*/")
        self._warn_pattern = re.compile(r"//\s*\[SECURITY/BUG WARNING\].*")
        self.set_theme(theme_name)

    def set_theme(self, theme_name: str = "dark") -> None:
        pal = get_editor_palette(theme_name)
        self.rules = []

        keyword_fmt = QTextCharFormat()
        keyword_fmt.setForeground(QColor(pal["hl_keyword"]))
        keyword_fmt.setFontWeight(QFont.Weight.Bold)
        keywords = (
            r"\b(int|void|char|short|long|float|double|unsigned|signed|size_t|"
            r"uint8_t|uint16_t|uint32_t|uint64_t|int8_t|int16_t|int32_t|int64_t|"
            r"bool|true|false|nullptr|NULL|if|else|while|for|do|switch|case|default|"
            r"break|continue|return|volatile|const|constexpr|static|extern|inline|"
            r"struct|class|enum|union|typedef|sizeof|public|private|protected|ISR)\b"
        )
        self.rules.append((re.compile(keywords), keyword_fmt))

        func_fmt = QTextCharFormat()
        func_fmt.setForeground(QColor(pal["hl_func"]))
        self.rules.append((re.compile(r"\b[a-zA-Z_][a-zA-Z0-9_]*(?=\()"), func_fmt))

        num_fmt = QTextCharFormat()
        num_fmt.setForeground(QColor(pal["hl_number"]))
        self.rules.append((re.compile(r"\b(0x[0-9a-fA-F]+|0b[01]+|[0-9]+)[uUlL]*\b"), num_fmt))

        prep_fmt = QTextCharFormat()
        prep_fmt.setForeground(QColor(pal["hl_preproc"]))
        self.rules.append((re.compile(r"^\s*#[a-zA-Z_]+[^\n]*"), prep_fmt))

        str_fmt = QTextCharFormat()
        str_fmt.setForeground(QColor(pal["hl_string"]))
        self.rules.append((re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''), str_fmt))

        self.comment_fmt = QTextCharFormat()
        self.comment_fmt.setForeground(QColor(pal["hl_comment"]))
        self.comment_fmt.setFontItalic(True)
        # Обычные однострочные комментарии идут ДО предупреждений [SECURITY/BUG WARNING]
        self.rules.append((re.compile(r"//[^\n]*"), self.comment_fmt))

        self.warn_fmt = QTextCharFormat()
        self.warn_fmt.setForeground(QColor(pal["hl_warning"]))
        self.warn_fmt.setFontWeight(QFont.Weight.Bold)
        self.rules.append((self._warn_pattern, self.warn_fmt))

        self.rehighlight()

    def highlightBlock(self, text: str):
        for pattern, fmt in self.rules:
            for match in pattern.finditer(text):
                start, end = match.span()
                self.setFormat(start, end - start, fmt)

        # Многострочные комментарии /* ... */
        self.setCurrentBlockState(0)
        start_idx = 0
        if self.previousBlockState() != 1:
            m_start = self._block_comment_start.search(text)
            start_idx = m_start.start() if m_start else -1

        while start_idx >= 0:
            search_from = start_idx + 2 if self.previousBlockState() != 1 or start_idx > 0 else 0
            m_end = self._block_comment_end.search(text, search_from)
            if m_end is None:
                self.setCurrentBlockState(1)
                self.setFormat(start_idx, len(text) - start_idx, self.comment_fmt)
                break
            comment_len = m_end.end() - start_idx
            self.setFormat(start_idx, comment_len, self.comment_fmt)
            m_next = self._block_comment_start.search(text, start_idx + comment_len)
            start_idx = m_next.start() if m_next else -1
