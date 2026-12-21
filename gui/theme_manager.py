"""
gui/theme_manager.py
Global QSS themes and theme-aware editor/highlighter palettes.
"""

from typing import Dict, List

THEMES = {
    "dark": "Ultra Charcoal (Тёмная)",
    "midnight_blue": "Midnight Blue (Глубокая синяя)",
    "matrix": "Matrix Terminal (Зелёная)",
    "light": "Clean Light (Светлая)",
}

_PALETTES: Dict[str, Dict[str, str]] = {
    "dark": {
        "bg": "#0F1115",
        "bg_alt": "#0A0B0E",
        "surface": "#14171E",
        "surface_hover": "#1E232D",
        "border": "#1E232B",
        "border_strong": "#2A313D",
        "text": "#E2E8F0",
        "text_muted": "#94A3B8",
        "accent": "#0EA5E9",
        "accent_strong": "#0284C7",
        "accent_text": "#38BDF8",
        "editor_bg": "#11141B",
        "editor_fg": "#D8DEE9",
        "editor_sel": "#264F78",
        "editor_line": "#1A202C",
        "gutter_bg": "#0C0F14",
        "gutter_fg": "#64748B",
        "hl_keyword": "#C678DD",
        "hl_mnemonic": "#E5C07B",
        "hl_register": "#61AFEF",
        "hl_func": "#61AFEF",
        "hl_label": "#C678DD",
        "hl_number": "#98C379",
        "hl_string": "#98C379",
        "hl_directive": "#56B6C2",
        "hl_preproc": "#E5C07B",
        "hl_comment": "#7F848E",
        "hl_warning": "#F87171",
        "term_rx": "#E2E8F0",
        "term_tx": "#38BDF8",
        "term_info": "#94A3B8",
        "term_ok": "#4ADE80",
        "term_err": "#F87171",
        "bug_fg": "#FCA5A5",
    },
    "midnight_blue": {
        "bg": "#0A101D",
        "bg_alt": "#050811",
        "surface": "#0E1626",
        "surface_hover": "#172B4D",
        "border": "#17253D",
        "border_strong": "#1E3A5F",
        "text": "#E2E8F0",
        "text_muted": "#7DD3FC",
        "accent": "#38BDF8",
        "accent_strong": "#0284C7",
        "accent_text": "#7DD3FC",
        "editor_bg": "#070C17",
        "editor_fg": "#E2E8F0",
        "editor_sel": "#1D4ED8",
        "editor_line": "#101B30",
        "gutter_bg": "#050811",
        "gutter_fg": "#64748B",
        "hl_keyword": "#C084FC",
        "hl_mnemonic": "#FBBF24",
        "hl_register": "#60A5FA",
        "hl_func": "#38BDF8",
        "hl_label": "#E879F9",
        "hl_number": "#34D399",
        "hl_string": "#4ADE80",
        "hl_directive": "#22D3EE",
        "hl_preproc": "#FBBF24",
        "hl_comment": "#64748B",
        "hl_warning": "#F87171",
        "term_rx": "#E2E8F0",
        "term_tx": "#38BDF8",
        "term_info": "#94A3B8",
        "term_ok": "#34D399",
        "term_err": "#FB7185",
        "bug_fg": "#FDA4AF",
    },
    "matrix": {
        "bg": "#070B08",
        "bg_alt": "#040705",
        "surface": "#0C150F",
        "surface_hover": "#14301E",
        "border": "#14301E",
        "border_strong": "#166534",
        "text": "#4ADE80",
        "text_muted": "#22C55E",
        "accent": "#22C55E",
        "accent_strong": "#15803D",
        "accent_text": "#86EFAC",
        "editor_bg": "#040805",
        "editor_fg": "#4ADE80",
        "editor_sel": "#14532D",
        "editor_line": "#0B1910",
        "gutter_bg": "#030604",
        "gutter_fg": "#15803D",
        "hl_keyword": "#86EFAC",
        "hl_mnemonic": "#BBF7D0",
        "hl_register": "#34D399",
        "hl_func": "#86EFAC",
        "hl_label": "#4ADE80",
        "hl_number": "#A3E635",
        "hl_string": "#BEF264",
        "hl_directive": "#2DD4BF",
        "hl_preproc": "#A3E635",
        "hl_comment": "#16A34A",
        "hl_warning": "#F87171",
        "term_rx": "#4ADE80",
        "term_tx": "#BBF7D0",
        "term_info": "#22C55E",
        "term_ok": "#86EFAC",
        "term_err": "#F87171",
        "bug_fg": "#FCA5A5",
    },
    "light": {
        "bg": "#F1F5F9",
        "bg_alt": "#FFFFFF",
        "surface": "#E2E8F0",
        "surface_hover": "#CBD5E1",
        "border": "#CBD5E1",
        "border_strong": "#94A3B8",
        "text": "#0F172A",
        "text_muted": "#475569",
        "accent": "#0284C7",
        "accent_strong": "#0369A1",
        "accent_text": "#0369A1",
        "editor_bg": "#FFFFFF",
        "editor_fg": "#0F172A",
        "editor_sel": "#BAE6FD",
        "editor_line": "#F1F5F9",
        "gutter_bg": "#F8FAFC",
        "gutter_fg": "#64748B",
        "hl_keyword": "#7C3AED",
        "hl_mnemonic": "#B45309",
        "hl_register": "#0369A1",
        "hl_func": "#1D4ED8",
        "hl_label": "#9333EA",
        "hl_number": "#15803D",
        "hl_string": "#15803D",
        "hl_directive": "#0F766E",
        "hl_preproc": "#B45309",
        "hl_comment": "#64748B",
        "hl_warning": "#DC2626",
        "term_rx": "#0F172A",
        "term_tx": "#0369A1",
        "term_info": "#475569",
        "term_ok": "#15803D",
        "term_err": "#DC2626",
        "bug_fg": "#B91C1C",
    },
}


def normalize_theme_name(theme_name: str = "dark") -> str:
    t = (theme_name or "dark").strip().lower()
    if "midnight" in t or "blue" in t:
        return "midnight_blue"
    if "light" in t:
        return "light"
    if "matrix" in t:
        return "matrix"
    return "dark"


def get_editor_palette(theme_name: str = "dark") -> Dict[str, str]:
    """Возвращает словарь цветов для редакторов, подсветки синтаксиса и терминала."""
    return dict(_PALETTES[normalize_theme_name(theme_name)])


def _build_qss(p: Dict[str, str], font_family: str) -> str:
    return f"""
    QWidget {{
        background-color: {p['bg']};
        color: {p['text']};
        font-family: {font_family};
        font-size: 12px;
        selection-background-color: {p['accent_strong']};
        selection-color: #FFFFFF;
    }}
    QMainWindow, QDialog {{
        background-color: {p['bg_alt']};
    }}
    QToolBar {{
        background-color: {p['bg_alt']};
        border-bottom: 1px solid {p['border']};
        spacing: 4px;
        padding: 3px 6px;
    }}
    QToolButton {{
        background-color: transparent;
        color: {p['text']};
        border: 1px solid transparent;
        border-radius: 4px;
        padding: 4px 8px;
    }}
    QToolButton:hover {{
        background-color: {p['surface_hover']};
        border-color: {p['border_strong']};
    }}
    QToolButton:disabled {{
        color: {p['text_muted']};
    }}
    QStatusBar {{
        background-color: {p['bg_alt']};
        color: {p['text_muted']};
        border-top: 1px solid {p['border']};
    }}
    QDockWidget {{
        color: {p['text_muted']};
        font-weight: 600;
    }}
    QDockWidget::title {{
        background: {p['surface']};
        color: {p['text']};
        padding: 6px 10px;
        border-bottom: 1px solid {p['border']};
    }}
    QGroupBox {{
        border: 1px solid {p['border']};
        border-radius: 4px;
        margin-top: 10px;
        padding-top: 8px;
        color: {p['text']};
        font-weight: 600;
    }}
    QGroupBox::title {{
        subcontrol-origin: margin;
        left: 8px;
        padding: 0 4px;
    }}
    QMenuBar {{
        background-color: {p['bg_alt']};
        color: {p['text']};
        border-bottom: 1px solid {p['border']};
    }}
    QMenuBar::item:selected {{
        background-color: {p['surface_hover']};
        color: {p['accent_text']};
    }}
    QMenu {{
        background-color: {p['surface']};
        color: {p['text']};
        border: 1px solid {p['border_strong']};
    }}
    QMenu::item:selected {{
        background-color: {p['accent_strong']};
        color: #FFFFFF;
    }}
    QTabWidget::pane {{
        border: 1px solid {p['border']};
        background-color: {p['bg']};
    }}
    QTabBar::tab {{
        background-color: {p['bg_alt']};
        color: {p['text_muted']};
        padding: 5px 10px;
        border: 1px solid {p['border']};
        border-bottom: none;
        margin-right: 2px;
    }}
    QTabBar::tab:selected {{
        background-color: {p['surface']};
        color: {p['accent_text']};
        border-top: 2px solid {p['accent']};
        font-weight: bold;
    }}
    QPushButton {{
        background-color: {p['surface']};
        color: {p['text']};
        border: 1px solid {p['border_strong']};
        border-radius: 4px;
        padding: 4px 10px;
        font-weight: 500;
    }}
    QPushButton:hover {{
        background-color: {p['surface_hover']};
        border-color: {p['accent']};
        color: {p['accent_text']};
    }}
    QPushButton:pressed {{
        background-color: {p['accent_strong']};
        color: #FFFFFF;
    }}
    QPushButton#dockToggleBtn {{
        background-color: transparent;
        color: {p['text']};
        font-size: 16px;
        border: none;
        border-radius: 4px;
        padding: 0;
    }}
    QPushButton#dockToggleBtn:hover {{
        background-color: {p['surface_hover']};
    }}
    QPushButton#dockToggleBtn:checked {{
        background-color: {p['accent_strong']};
        color: #FFFFFF;
    }}
    QComboBox {{
        background-color: {p['editor_bg']};
        color: {p['editor_fg']};
        border: 1px solid {p['border_strong']};
        border-radius: 4px;
        padding: 4px 8px;
    }}
    QComboBox QAbstractItemView {{
        background-color: {p['surface']};
        color: {p['text']};
        selection-background-color: {p['accent_strong']};
        selection-color: #FFFFFF;
    }}
    QPlainTextEdit, QTextEdit, QTextBrowser, QLineEdit, QListWidget, QTreeWidget, QSpinBox {{
        background-color: {p['editor_bg']};
        color: {p['editor_fg']};
        border: 1px solid {p['border']};
        border-radius: 4px;
        font-family: 'Cascadia Code', 'Consolas', 'DejaVu Sans Mono', monospace;
    }}
    QTreeWidget {{
        alternate-background-color: {p['surface']};
        selection-background-color: {p['accent_strong']};
        selection-color: #FFFFFF;
    }}
    QTreeWidget::item {{
        padding: 3px 4px;
    }}
    QLabel#stringsCountLabel, QLabel#stringsHintLabel {{
        color: {p['text_muted']};
        font-size: 11px;
    }}
    QHeaderView::section {{
        background-color: {p['surface']};
        color: {p['text']};
        border: 1px solid {p['border']};
        padding: 3px 6px;
        font-weight: 600;
    }}
    QTextBrowser {{
        font-family: {font_family};
        font-size: 13px;
    }}
    QPlainTextEdit:focus, QTextEdit:focus, QLineEdit:focus {{
        border: 1px solid {p['accent']};
    }}
    QProgressBar {{
        background-color: {p['editor_bg']};
        border: 1px solid {p['border']};
        border-radius: 4px;
        text-align: center;
        color: {p['text']};
    }}
    QProgressBar::chunk {{
        background-color: {p['accent']};
        border-radius: 3px;
    }}
    QCheckBox {{
        spacing: 6px;
        color: {p['text']};
    }}
    QScrollBar:vertical, QScrollBar:horizontal {{
        background-color: {p['bg_alt']};
        border: none;
    }}
    QScrollBar::handle:vertical, QScrollBar::handle:horizontal {{
        background-color: {p['border_strong']};
        border-radius: 3px;
    }}
    QScrollBar::handle:hover {{
        background-color: {p['accent']};
    }}
    """


class ThemeManager:
    @classmethod
    def get_names(cls) -> List[str]:
        return list(THEMES.keys())

    @classmethod
    def get_stylesheet(cls, theme_name: str = "dark") -> str:
        norm = normalize_theme_name(theme_name)
        font_family = "'Consolas', monospace" if norm == "matrix" else "'Segoe UI', 'Ubuntu', sans-serif"
        return _build_qss(_PALETTES[norm], font_family)


def get_theme_stylesheet(theme_name: str = "dark") -> str:
    return ThemeManager.get_stylesheet(theme_name)


def apply_theme(target, theme_name: str = "dark"):
    target.setStyleSheet(ThemeManager.get_stylesheet(theme_name))
