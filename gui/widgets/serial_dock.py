"""
Интерактивный терминал Serial-порта (ASCII / Raw HEX)
"""

import sys
from pathlib import Path

_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent

from PySide6.QtWidgets import (
    QDockWidget, QWidget, QVBoxLayout, QHBoxLayout,
    QComboBox, QPushButton, QTextEdit, QLineEdit,
    QCheckBox, QLabel, QSplitter
)
from PySide6.QtCore import Qt, Signal, Slot
from PySide6.QtGui import QTextCursor, QFont, QColor

from core.terminal.serial_client import SerialClient, SerialConfig
from core.i18n import tr


class SerialDockWidget(QDockWidget):
    """Панель терминала UART/Serial с поддержкой HEX и ASCII."""

    def __init__(self, parent=None):
        super().__init__(tr("serial_terminal_title"), parent)
        self.setObjectName("SerialDockWidget")
        self.setAllowedAreas(Qt.DockWidgetArea.BottomDockWidgetArea | Qt.DockWidgetArea.RightDockWidgetArea)

        self.serial_client = SerialClient()
        self.serial_client.data_received.connect(self._on_data_received)
        self.serial_client.error_occurred.connect(self._on_error)

        self._setup_ui()
        self.refresh_ports()

    def _setup_ui(self):
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(4)

        # Верхняя панель: выбор порта, скорости и кнопка подключения
        top_bar = QHBoxLayout()
        top_bar.setSpacing(6)

        self.port_combo = QComboBox()
        self.port_combo.setMinimumWidth(120)

        self.refresh_btn = QPushButton("⟳")
        self.refresh_btn.setToolTip("Обновить список портов")
        self.refresh_btn.setMaximumWidth(30)
        self.refresh_btn.clicked.connect(self.refresh_ports)

        self.baud_combo = QComboBox()
        for baud in ["9600", "19200", "38400", "57600", "115200", "230400", "500000", "1000000"]:
            self.baud_combo.addItem(baud)
        self.baud_combo.setCurrentText("115200")

        self.connect_btn = QPushButton(tr("Connect"))
        self.connect_btn.clicked.connect(self.toggle_connection)

        self.hex_view_chk = QCheckBox(tr("Check HEX view"))
        self.autoscroll_chk = QCheckBox(tr("Check autoscroll"))
        self.autoscroll_chk.setChecked(True)

        self.clear_btn = QPushButton(tr("Clear"))
        self.clear_btn.clicked.connect(self.clear_terminal)

        top_bar.addWidget(QLabel("Port:"))
        top_bar.addWidget(self.port_combo)
        top_bar.addWidget(self.refresh_btn)
        top_bar.addWidget(QLabel("Baud:"))
        top_bar.addWidget(self.baud_combo)
        top_bar.addWidget(self.connect_btn)
        top_bar.addWidget(self.hex_view_chk)
        top_bar.addWidget(self.autoscroll_chk)
        top_bar.addStretch()
        top_bar.addWidget(self.clear_btn)

        layout.addLayout(top_bar)

        # Окно терминала (консольный вывод)
        self.terminal_view = QTextEdit()
        self.terminal_view.setReadOnly(True)
        self.terminal_view.setFont(QFont("Consolas", 10))
        layout.addWidget(self.terminal_view)

        # Нижняя панель: ввод команды (ASCII / HEX)
        bottom_bar = QHBoxLayout()
        self.send_input = QLineEdit()
        self.send_input.setPlaceholderText("Введите текст или HEX байты (напр. AA BB 01 FF)...")
        self.send_input.returnPressed.connect(self.send_data)

        self.hex_send_chk = QCheckBox("HEX Send")

        self.send_btn = QPushButton(tr("Send"))
        self.send_btn.clicked.connect(self.send_data)

        bottom_bar.addWidget(self.send_input)
        bottom_bar.addWidget(self.hex_send_chk)
        bottom_bar.addWidget(self.send_btn)

        layout.addLayout(bottom_bar)
        self.setWidget(container)

    def refresh_ports(self):
        """Сканирование доступных COM-портов в системе."""
        current = self.port_combo.currentText()
        self.port_combo.clear()
        ports = SerialClient.list_available_ports()
        for p in ports:
            self.port_combo.addItem(p)
        if current:
            idx = self.port_combo.findText(current)
            if idx >= 0:
                self.port_combo.setCurrentIndex(idx)

    def toggle_connection(self):
        """Подключение / отключение от выбранного порта."""
        if self.serial_client.is_connected:
            self.serial_client.disconnect()
            self.connect_btn.setText(tr("btn_connect"))
            self.connect_btn.setStyleSheet("")
            self._append_log("[INFO] Disconnected.\n", color="#888888")
        else:
            port = self.port_combo.currentText()
            if not port:
                self._append_log("[ERROR] No port selected.\n", color="#FF5555")
                return
            baud = int(self.baud_combo.currentText())
            cfg = SerialConfig(port=port, baudrate=baud)
            success, err = self.serial_client.connect(cfg)
            if success:
                self.connect_btn.setText(tr("btn_disconnect"))
                self.connect_btn.setStyleSheet("background-color: #2E7D32; color: white;")
                self._append_log(f"[INFO] Connected to {port} @ {baud} bps\n", color="#55FF55")
            else:
                self._append_log(f"[ERROR] Failed to connect: {err}\n", color="#FF5555")

    def send_data(self):
        """Отправка данных (ASCII строка или HEX массив)."""
        text = self.send_input.text().strip()
        if not text or not self.serial_client.is_connected:
            return

        if self.hex_send_chk.isChecked():
            try:
                clean_hex = text.replace("0x", "").replace(" ", "").replace(",", "")
                payload = bytes.fromhex(clean_hex)
                self.serial_client.send_bytes(payload)
                self._append_log(f"[TX HEX] {payload.hex(' ').upper()}\n", color="#81D4FA")
            except ValueError:
                self._append_log("[ERROR] Некорректный HEX формат!\n", color="#FF5555")
                return
        else:
            payload = (text + "\r\n").encode("utf-8")
            self.serial_client.send_bytes(payload)
            self._append_log(f"[TX] {text}\n", color="#81D4FA")

        self.send_input.clear()

    @Slot(bytes)
    def _on_data_received(self, data: bytes):
        if self.hex_view_chk.isChecked():
            hex_str = data.hex(" ").upper()
            self._append_log(f"{hex_str} ", color="#E0E0E0")
        else:
            text = data.decode("utf-8", errors="replace")
            self._append_log(text, color="#E0E0E0")

    @Slot(str)
    def _on_error(self, err_msg: str):
        self._append_log(f"\n[SERIAL ERROR] {err_msg}\n", color="#FF5252")
        self.connect_btn.setText(tr("btn_connect"))
        self.connect_btn.setStyleSheet("")

    def _append_log(self, text: str, color: str = "#E0E0E0"):
        cursor = self.terminal_view.textCursor()
        # ИСПРАВЛЕНИЕ: Корректный вызов Enum в PySide6
        cursor.movePosition(QTextCursor.MoveOperation.End)
        self.terminal_view.setTextCursor(cursor)
        self.terminal_view.setTextColor(QColor(color))
        self.terminal_view.insertPlainText(text)

        if self.autoscroll_chk.isChecked():
            self.terminal_view.moveCursor(QTextCursor.MoveOperation.End)

    def clear_terminal(self):
        self.terminal_view.clear()