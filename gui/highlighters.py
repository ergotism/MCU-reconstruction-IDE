# gui/highlighters.py
import re
from PySide6.QtGui import QColor, QFont, QSyntaxHighlighter, QTextCharFormat


class AsmHighlighter(QSyntaxHighlighter):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.rules = []

        # Формат инструкций (оранжевый)
        keyword_fmt = QTextCharFormat()
        keyword_fmt.setForeground(QColor("#E5C07B"))
        keyword_fmt.setFontWeight(QFont.Bold)
        keywords = [
            r"\b(jmp|rjmp|call|rcall|ret|reti|eor|clr|ldi|lds|sts|out|in|mov|add|sub|inc|dec|nop|brne|breq|brcs|brcc|brsh|brlo|brmi|brpl|sbi|cbi|sbrc|sbrs)\b"
        ]
        for kw in keywords:
            self.rules.append((re.compile(kw, re.IGNORECASE), keyword_fmt))

        # Регистры (синий)
        reg_fmt = QTextCharFormat()
        reg_fmt.setForeground(QColor("#61AFEF"))
        self.rules.append((re.compile(r"\b(r[0-9]|r[12][0-9]|r3[01]|X|Y|Z|SP|SREG)\b", re.IGNORECASE), reg_fmt))

        # Метки (фиолетовый)
        label_fmt = QTextCharFormat()
        label_fmt.setForeground(QColor("#C678DD"))
        label_fmt.setFontWeight(QFont.Bold)
        self.rules.append((re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*:"), label_fmt))

        # Числа (зеленый)
        num_fmt = QTextCharFormat()
        num_fmt.setForeground(QColor("#98C379"))
        self.rules.append((re.compile(r"\b(0x[0-9a-fA-F]+|[0-9]+)\b"), num_fmt))

        # Директивы (.section, .byte и т.д.)
        dir_fmt = QTextCharFormat()
        dir_fmt.setForeground(QColor("#56B6C2"))
        self.rules.append((re.compile(r"\.[a-zA-Z_]+"), dir_fmt))

        # Комментарии (серый курсив)
        self.comment_fmt = QTextCharFormat()
        self.comment_fmt.setForeground(QColor("#7F848E"))
        self.comment_fmt.setFontItalic(True)
        self.rules.append((re.compile(r";[^\n]*"), self.comment_fmt))

    def highlightBlock(self, text: str):
        for pattern, fmt in self.rules:
            for match in pattern.finditer(text):
                start, end = match.span()
                self.setFormat(start, end - start, fmt)


class CppHighlighter(QSyntaxHighlighter):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.rules = []

        # Ключевые слова C++
        keyword_fmt = QTextCharFormat()
        keyword_fmt.setForeground(QColor("#C678DD"))
        keyword_fmt.setFontWeight(QFont.Bold)
        keywords = [
            r"\b(int|void|char|uint8_t|uint16_t|uint32_t|bool|true|false|if|else|while|for|return|volatile|const|struct|class|public|private)\b"
        ]
        for kw in keywords:
            self.rules.append((re.compile(kw), keyword_fmt))

        # Функции
        func_fmt = QTextCharFormat()
        func_fmt.setForeground(QColor("#61AFEF"))
        self.rules.append((re.compile(r"\b[a-zA-Z_][a-zA-Z0-9_]*(?=\()"), func_fmt))

        # Препроцессор
        prep_fmt = QTextCharFormat()
        prep_fmt.setForeground(QColor("#E5C07B"))
        self.rules.append((re.compile(r"#[a-zA-Z_]+[^\n]*"), prep_fmt))

        # Предупреждения об уязвимостях (красный жирный)
        warn_fmt = QTextCharFormat()
        warn_fmt.setForeground(QColor("#E06C75"))
        warn_fmt.setFontWeight(QFont.Bold)
        self.rules.append((re.compile(r"//\s*\[SECURITY/BUG WARNING\].*"), warn_fmt))

        # Обычные комментарии
        comment_fmt = QTextCharFormat()
        comment_fmt.setForeground(QColor("#7F848E"))
        comment_fmt.setFontItalic(True)
        self.rules.append((re.compile(r"//[^\n]*"), comment_fmt))

    def highlightBlock(self, text: str):
        for pattern, fmt in self.rules:
            for match in pattern.finditer(text):
                start, end = match.span()
                self.setFormat(start, end - start, fmt)