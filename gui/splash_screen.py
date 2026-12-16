"""
gui/splash_screen.py
Draggable and centered splash screen with flexible API.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QProgressBar,
    QGraphicsDropShadowEffect, QApplication
)
from PySide6.QtCore import Qt, QPoint
from PySide6.QtGui import QColor


class AppSplashScreen(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)

        self.setWindowFlags(
            Qt.WindowType.FramelessWindowHint |
            Qt.WindowType.SplashScreen |
            Qt.WindowType.WindowStaysOnTopHint
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setFixedSize(540, 310)

        self._drag_pos = QPoint()

        self._init_ui()
        self._center_on_screen()

    def _init_ui(self):
        self.container = QWidget(self)
        self.container.setGeometry(10, 10, 520, 290)
        self.container.setObjectName("splashContainer")
        self.container.setStyleSheet("""
            QWidget#splashContainer {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                    stop:0 #0B0D11, stop:0.5 #11141A, stop:1 #171B22);
                border: 1px solid #0EA5E9;
                border-radius: 12px;
            }
            QLabel {
                color: #F1F5F9;
                font-family: 'Segoe UI', 'Ubuntu', sans-serif;
            }
            QProgressBar {
                background-color: #07090D;
                border: 1px solid #1E293B;
                border-radius: 4px;
                text-align: center;
                color: #94A3B8;
                font-size: 11px;
                font-weight: bold;
                height: 14px;
            }
            QProgressBar::chunk {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #0284C7, stop:1 #38BDF8);
                border-radius: 3px;
            }
        """)

        shadow = QGraphicsDropShadowEffect(self)
        shadow.setBlurRadius(26)
        shadow.setColor(QColor(14, 165, 233, 90))
        shadow.setOffset(0, 4)
        self.container.setGraphicsEffect(shadow)

        layout = QVBoxLayout(self.container)
        layout.setContentsMargins(30, 26, 30, 26)
        layout.setSpacing(10)

        # Header Badge
        top_layout = QHBoxLayout()
        self.lbl_badge = QLabel("⚡ MCU RECONSTRUCTION IDE", self.container)
        self.lbl_badge.setStyleSheet("color: #0EA5E9; font-size: 11px; font-weight: 800; letter-spacing: 1px;")
        self.lbl_version = QLabel("v1.0.0", self.container)
        self.lbl_version.setStyleSheet("color: #64748B; font-size: 11px; font-weight: 600;")
        top_layout.addWidget(self.lbl_badge)
        top_layout.addStretch()
        top_layout.addWidget(self.lbl_version)
        layout.addLayout(top_layout)

        # Title & Subtitle
        self.lbl_title = QLabel("Microcontroller Firmware Reverse IDE", self.container)
        self.lbl_title.setStyleSheet("font-size: 21px; font-weight: 800; color: #FFFFFF;")
        layout.addWidget(self.lbl_title)

        self.lbl_subtitle = QLabel(
            "Bit-Exact Disassembly • Hybrid AI Synthesizer • Behavioral Equivalence",
            self.container
        )
        self.lbl_subtitle.setStyleSheet("font-size: 12px; color: #94A3B8;")
        layout.addWidget(self.lbl_subtitle)

        layout.addStretch()

        # Status text
        self.lbl_status = QLabel("Инициализация системы...", self.container)
        self.lbl_status.setStyleSheet("font-size: 12px; color: #38BDF8; font-weight: 500;")
        layout.addWidget(self.lbl_status)

        # Progress bar
        self.progress_bar = QProgressBar(self.container)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(10)
        self.progress_bar.setTextVisible(False)
        layout.addWidget(self.progress_bar)

        # Footer
        self.lbl_footer = QLabel("Protected Read-Only Architecture • Non-Destructive", self.container)
        self.lbl_footer.setStyleSheet("font-size: 10px; color: #475569; font-style: italic;")
        self.lbl_footer.setAlignment(Qt.AlignmentFlag.AlignRight)
        layout.addWidget(self.lbl_footer)

    def _center_on_screen(self):
        """Центрирование окна на активном мониторе."""
        screen = QApplication.primaryScreen()
        if screen:
            geo = screen.availableGeometry()
            x = geo.x() + (geo.width() - self.width()) // 2
            y = geo.y() + (geo.height() - self.height()) // 2
            self.move(x, y)

    # --- Поддержка перетаскивания мышью ---
    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self._drag_pos = event.globalPosition().toPoint() - self.frameGeometry().topLeft()
            event.accept()

    def mouseMoveEvent(self, event):
        if event.buttons() == Qt.MouseButton.LeftButton and not self._drag_pos.isNull():
            self.move(event.globalPosition().toPoint() - self._drag_pos)
            event.accept()

    def mouseReleaseEvent(self, event):
        self._drag_pos = QPoint()
        event.accept()

    # --- Методы обновления статуса (все алиасы) ---
    def set_message(self, message: str):
        self.lbl_status.setText(message)
        QApplication.processEvents()

    def set_progress(self, value: int, message: str = None):
        self.progress_bar.setValue(max(0, min(100, value)))
        if message:
            self.lbl_status.setText(message)
        QApplication.processEvents()

    def update_progress(self, value: int, message: str = ""):
        self.set_progress(value, message)

    def showMessage(self, message: str, alignment=None, color=None):
        self.set_message(message)

    def finish(self, main_window=None):
        if main_window:
            main_window.show()
            main_window.raise_()
            main_window.activateWindow()
        self.close()