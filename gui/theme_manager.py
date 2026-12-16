"""
gui/theme_manager.py
Ultra Charcoal Dark and Deep Midnight Blue themes with global QSS.
"""

from typing import List


THEMES = {
    "dark": "Ultra Charcoal (Тёмная)",
    "midnight_blue": "Midnight Blue (Глубокая синяя)",
    "matrix": "Matrix Terminal (Зелёная)",
    "light": "Clean Light (Светлая)"
}


class ThemeManager:
    @classmethod
    def get_names(cls) -> List[str]:
        return list(THEMES.keys())

    @classmethod
    def get_stylesheet(cls, theme_name: str = "dark") -> str:
        t = (theme_name or "dark").lower()
        if "midnight" in t or "blue" in t:
            return cls._midnight_blue_qss()
        elif "light" in t:
            return cls._light_qss()
        elif "matrix" in t:
            return cls._matrix_qss()
        else:
            return cls._ultra_charcoal_qss()

    # -------------------------------------------------------------------------
    # 1. ULTRA CHARCOAL (Глубокая тёмная)
    # -------------------------------------------------------------------------
    @staticmethod
    def _ultra_charcoal_qss() -> str:
        return """
        QWidget {
            background-color: #0F1115;
            color: #E2E8F0;
            font-family: 'Segoe UI', 'Ubuntu', sans-serif;
            font-size: 12px;
            selection-background-color: #0284C7;
            selection-color: #FFFFFF;
        }
        QMainWindow, QDialog {
            background-color: #0A0B0E;
        }
        QDockWidget {
            color: #94A3B8;
            font-weight: 600;
        }
        QDockWidget::title {
            background: #14171E;
            padding: 6px 10px;
            border-bottom: 1px solid #1E232B;
        }
        QMenuBar {
            background-color: #0A0B0E;
            color: #CBD5E1;
            border-bottom: 1px solid #1E232B;
        }
        QMenuBar::item:selected {
            background-color: #1A1F29;
            color: #38BDF8;
        }
        QMenu {
            background-color: #14171E;
            color: #E2E8F0;
            border: 1px solid #232832;
        }
        QMenu::item:selected {
            background-color: #0284C7;
            color: #FFFFFF;
        }
        QTabWidget::pane {
            border: 1px solid #1E232B;
            background-color: #0F1115;
        }
        QTabBar::tab {
            background-color: #0A0B0E;
            color: #94A3B8;
            padding: 7px 16px;
            border: 1px solid #1E232B;
            border-bottom: none;
            margin-right: 2px;
        }
        QTabBar::tab:selected {
            background-color: #14171E;
            color: #38BDF8;
            border-top: 2px solid #0EA5E9;
            font-weight: bold;
        }
        QPushButton {
            background-color: #171A21;
            color: #F1F5F9;
            border: 1px solid #232832;
            border-radius: 4px;
            padding: 5px 14px;
            font-weight: 500;
        }
        QPushButton:hover {
            background-color: #1E232D;
            border-color: #0EA5E9;
            color: #38BDF8;
        }
        QPushButton:pressed {
            background-color: #0284C7;
            color: #FFFFFF;
        }
        QPlainTextEdit, QTextEdit, QLineEdit {
            background-color: #07080A;
            color: #F8FAFC;
            border: 1px solid #1E232B;
            border-radius: 4px;
            font-family: 'Cascadia Code', 'Consolas', monospace;
        }
        QPlainTextEdit:focus, QTextEdit:focus, QLineEdit:focus {
            border: 1px solid #0EA5E9;
        }
        QScrollBar:vertical, QScrollBar:horizontal {
            background-color: #07080A;
            border: none;
        }
        QScrollBar::handle:vertical, QScrollBar::handle:horizontal {
            background-color: #1E232B;
            border-radius: 3px;
        }
        QScrollBar::handle:hover {
            background-color: #0EA5E9;
        }
        """

    # -------------------------------------------------------------------------
    # 2. MIDNIGHT BLUE (Глубокая синяя)
    # -------------------------------------------------------------------------
    @staticmethod
    def _midnight_blue_qss() -> str:
        return """
        QWidget {
            background-color: #0A101D;
            color: #E2E8F0;
            font-family: 'Segoe UI', 'Ubuntu', sans-serif;
            font-size: 12px;
            selection-background-color: #0284C7;
            selection-color: #FFFFFF;
        }
        QMainWindow, QDialog {
            background-color: #050811;
        }
        QDockWidget {
            color: #7DD3FC;
            font-weight: 600;
        }
        QDockWidget::title {
            background: #0E1626;
            padding: 6px 10px;
            border-bottom: 1px solid #17253D;
        }
        QMenuBar {
            background-color: #050811;
            color: #94A3B8;
            border-bottom: 1px solid #17253D;
        }
        QMenuBar::item:selected {
            background-color: #101E35;
            color: #38BDF8;
        }
        QMenu {
            background-color: #0E1626;
            color: #E2E8F0;
            border: 1px solid #17253D;
        }
        QMenu::item:selected {
            background-color: #0284C7;
            color: #FFFFFF;
        }
        QTabWidget::pane {
            border: 1px solid #17253D;
            background-color: #0A101D;
        }
        QTabBar::tab {
            background-color: #060B14;
            color: #64748B;
            padding: 7px 16px;
            border: 1px solid #17253D;
            border-bottom: none;
            margin-right: 2px;
        }
        QTabBar::tab:selected {
            background-color: #0E1626;
            color: #38BDF8;
            border-top: 2px solid #38BDF8;
            font-weight: bold;
        }
        QPushButton {
            background-color: #0F1C33;
            color: #F8FAFC;
            border: 1px solid #1A3157;
            border-radius: 4px;
            padding: 5px 14px;
        }
        QPushButton:hover {
            background-color: #172B4D;
            border-color: #38BDF8;
            color: #38BDF8;
        }
        QPushButton:pressed {
            background-color: #0284C7;
            color: #FFFFFF;
        }
        QPlainTextEdit, QTextEdit, QLineEdit {
            background-color: #050811;
            color: #F8FAFC;
            border: 1px solid #17253D;
            border-radius: 4px;
            font-family: 'Cascadia Code', 'Consolas', monospace;
        }
        QPlainTextEdit:focus, QTextEdit:focus, QLineEdit:focus {
            border: 1px solid #38BDF8;
        }
        QScrollBar:vertical, QScrollBar:horizontal {
            background-color: #050811;
        }
        QScrollBar::handle:vertical, QScrollBar::handle:horizontal {
            background-color: #17253D;
            border-radius: 3px;
        }
        QScrollBar::handle:hover {
            background-color: #38BDF8;
        }
        """

    # -------------------------------------------------------------------------
    # 3. Clean Light & Matrix
    # -------------------------------------------------------------------------
    @staticmethod
    def _light_qss() -> str:
        return """
        QWidget { background-color: #F8FAFC; color: #0F172A; font-family: 'Segoe UI', sans-serif; font-size: 12px; }
        QMainWindow, QDialog { background-color: #FFFFFF; }
        QDockWidget::title { background: #E2E8F0; color: #0F172A; padding: 6px; border-bottom: 1px solid #CBD5E1; }
        QPushButton { background-color: #FFFFFF; color: #0F172A; border: 1px solid #CBD5E1; border-radius: 4px; padding: 5px 12px; }
        QPushButton:hover { background-color: #F1F5F9; border-color: #0284C7; color: #0284C7; }
        QPlainTextEdit, QTextEdit, QLineEdit { background-color: #FFFFFF; color: #0F172A; border: 1px solid #CBD5E1; }
        """

    @staticmethod
    def _matrix_qss() -> str:
        return """
        QWidget { background-color: #0A0F0D; color: #22C55E; font-family: 'Consolas', monospace; font-size: 12px; }
        QMainWindow, QDialog { background-color: #050807; }
        QDockWidget::title { background: #0E1713; color: #4ADE80; border-bottom: 1px solid #142E20; }
        QPushButton { background-color: #0E1A14; color: #4ADE80; border: 1px solid #15803D; border-radius: 4px; padding: 5px 12px; }
        QPushButton:hover { background-color: #14532D; color: #86EFAC; }
        QPlainTextEdit, QTextEdit, QLineEdit { background-color: #050807; color: #4ADE80; border: 1px solid #15803D; }
        """


# Функция-алиас для прямой совместимости со всеми существующими импортами
def get_theme_stylesheet(theme_name: str = "dark") -> str:
    return ThemeManager.get_stylesheet(theme_name)


def apply_theme(target, theme_name: str = "dark"):
    target.setStyleSheet(ThemeManager.get_stylesheet(theme_name))