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

from PySide6.QtCore import Qt, Slot
from PySide6.QtGui import QColor, QFont, QTextCursor
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDockWidget, QHBoxLayout,
    QLabel, QLineEdit, QPushButton, QTextEdit, QVBoxLayout, QWidget,
)

from PySide6.QtGui import QIntValidator
from core.config_manager import config
from core.i18n import tr
from core.mcu_profiles import (
    MAX_BAUDRATE,
    MIN_BAUDRATE,
    STANDARD_BAUDRATES as _CORE_BAUDRATES,
)
from core.terminal.serial_client import SerialClient, SerialConfig
from gui.theme_manager import get_editor_palette


STANDARD_BAUDRATES = [str(b) for b in _CORE_BAUDRATES]


class SerialDockWidget(QDockWidget):
    """Панель терминала UART/Serial с поддержкой HEX и ASCII."""

    def __init__(self, parent=None, theme_name: str = "dark"):
        super().__init__(tr("serial_terminal_title"), parent)
        self.setObjectName("SerialDockWidget")
        self.setAllowedAreas(
            Qt.DockWidgetArea.BottomDockWidgetArea | Qt.DockWidgetArea.RightDockWidgetArea
        )
        self._pal = get_editor_palette(theme_name)
        self._io_test_lines: list[str] = []  # draft only; never transmitted to a COM port

        self.serial_client = SerialClient(self)
        self.serial_client.data_received.connect(self._on_data_received)
        self.serial_client.error_occurred.connect(self._on_error)
        self.serial_client.connection_changed.connect(self._on_connection_changed)

        self._setup_ui()
        self.apply_theme(theme_name)
        self.refresh_ports()

    def _setup_ui(self):
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(4)

        top1 = QHBoxLayout()
        top1.setSpacing(4)
        self.port_combo = QComboBox()
        self.port_combo.setMinimumWidth(90)
        self.port_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.port_combo.setMinimumContentsLength(8)

        self.refresh_btn = QPushButton("⟳")
        self.refresh_btn.setToolTip("Обновить список портов")
        self.refresh_btn.setMaximumWidth(28)
        self.refresh_btn.clicked.connect(self.refresh_ports)

        self.baud_combo = QComboBox()
        self.baud_combo.setEditable(True)
        self.baud_combo.setValidator(QIntValidator(MIN_BAUDRATE, MAX_BAUDRATE, self.baud_combo))
        self.baud_combo.setToolTip(f"Скорость UART ({MIN_BAUDRATE}..{MAX_BAUDRATE} бод)")
        self.baud_combo.setMinimumWidth(78)
        for baud in STANDARD_BAUDRATES:
            self.baud_combo.addItem(baud)
        default_baud = str(config.get("default_baudrate", 115200))
        if self.baud_combo.findText(default_baud) < 0:
            self.baud_combo.addItem(default_baud)
        self.baud_combo.setCurrentText(default_baud)

        self.connect_btn = QPushButton(tr("btn_connect"))
        self.connect_btn.setStyleSheet("padding: 2px 8px; font-size: 11px;")
        self.connect_btn.clicked.connect(self.toggle_connection)

        self.hex_view_chk = QCheckBox(tr("chk_hex_view"))
        self.autoscroll_chk = QCheckBox(tr("chk_autoscroll"))
        self.autoscroll_chk.setChecked(True)

        self.clear_btn = QPushButton(tr("btn_clear"))
        self.clear_btn.setStyleSheet("padding: 2px 8px; font-size: 11px;")
        self.clear_btn.clicked.connect(self.clear_terminal)

        top1.addWidget(QLabel("Port:"))
        top1.addWidget(self.port_combo, 1)
        top1.addWidget(self.refresh_btn)
        top1.addWidget(QLabel("Baud:"))
        top1.addWidget(self.baud_combo)
        top1.addWidget(self.connect_btn)
        layout.addLayout(top1)

        top2 = QHBoxLayout()
        top2.setSpacing(6)
        top2.addWidget(self.hex_view_chk)
        top2.addWidget(self.autoscroll_chk)
        top2.addStretch()
        top2.addWidget(self.clear_btn)
        layout.addLayout(top2)

        self.terminal_view = QTextEdit()
        self.terminal_view.setMinimumHeight(45)
        self.terminal_view.setReadOnly(True)
        self.terminal_view.setFont(QFont("Consolas", 10))
        layout.addWidget(self.terminal_view)

        bottom_bar = QHBoxLayout()
        self.send_input = QLineEdit()
        self.send_input.setPlaceholderText("Введите текст или HEX байты (напр. AA BB 01 FF)...")
        self.send_input.returnPressed.connect(self.send_data)

        self.hex_send_chk = QCheckBox("HEX Send")

        self.send_btn = QPushButton(tr("btn_send"))
        self.send_btn.clicked.connect(self.send_data)
        self.io_test_btn = QPushButton("В I/O-тест")
        self.io_test_btn.setToolTip("Добавить ASCII-строку с завершением LF в отдельный автоматический тест; COM-порт не используется")
        self.io_test_btn.clicked.connect(self.queue_io_test_line)
        self.io_test_clear_btn = QPushButton("Сброс I/O")
        self.io_test_clear_btn.setToolTip("Удалить только подготовленные команды I/O-теста; журнал и COM-порт не менять")
        self.io_test_clear_btn.clicked.connect(self.clear_io_test_lines)

        bottom_bar.addWidget(self.send_input)
        bottom_bar.addWidget(self.hex_send_chk)
        bottom_bar.addWidget(self.send_btn)
        bottom_bar.addWidget(self.io_test_btn)
        bottom_bar.addWidget(self.io_test_clear_btn)

        layout.addLayout(bottom_bar)
        self.setWidget(container)

    def apply_theme(self, theme_name: str = "dark") -> None:
        self._pal = get_editor_palette(theme_name)
        self.terminal_view.setStyleSheet(
            f"QTextEdit {{ background-color: {self._pal['editor_bg']}; color: {self._pal['term_rx']}; }}"
        )

    def retranslate_ui(self) -> None:
        self.setWindowTitle(tr("dock_terminal"))
        self.connect_btn.setText(
            tr("btn_disconnect") if self.serial_client.is_connected else tr("btn_connect")
        )
        self.hex_view_chk.setText(tr("chk_hex_view"))
        self.autoscroll_chk.setText(tr("chk_autoscroll"))
        self.clear_btn.setText(tr("btn_clear"))
        self.send_btn.setText(tr("btn_send"))

    def set_default_baudrate(self, baudrate: int) -> None:
        if self.serial_client.is_connected:
            return
        text = str(baudrate)
        if self.baud_combo.findText(text) < 0:
            self.baud_combo.addItem(text)
        self.baud_combo.setCurrentText(text)

    def refresh_ports(self):
        """Сканирование доступных COM-портов в системе."""
        current = self.port_combo.currentText()
        self.port_combo.clear()
        for p in SerialClient.list_available_ports():
            self.port_combo.addItem(p)
        if current:
            idx = self.port_combo.findText(current)
            if idx >= 0:
                self.port_combo.setCurrentIndex(idx)

    def toggle_connection(self):
        """Подключение / отключение от выбранного порта."""
        if self.serial_client.is_connected:
            self.serial_client.close_port()
            self._append_log("[INFO] Disconnected.\n", color=self._pal["term_info"])
        else:
            port = self.port_combo.currentText()
            if not port:
                self._append_log("[ERROR] No port selected.\n", color=self._pal["term_err"])
                return
            try:
                baud = int(self.baud_combo.currentText().strip())
                if not (MIN_BAUDRATE <= baud <= MAX_BAUDRATE):
                    raise ValueError
            except ValueError:
                self._append_log(
                    f"[ERROR] Baudrate must be between {MIN_BAUDRATE} and {MAX_BAUDRATE}.\n",
                    color=self._pal["term_err"],
                )
                return
            cfg = SerialConfig(port=port, baudrate=baud)
            success, err = self.serial_client.open_port(cfg)
            if success:
                self._append_log(f"[INFO] Connected to {port} @ {baud} bps\n", color=self._pal["term_ok"])
            else:
                self._append_log(f"[ERROR] Failed to connect: {err}\n", color=self._pal["term_err"])

    @property
    def io_test_lines(self) -> list[str]:
        return self._io_test_lines[:]

    def clear_io_test_lines(self) -> None:
        self._io_test_lines.clear()

    def queue_io_test_line(self) -> None:
        """Draft a terminal command for the managed runner, never physical TX."""
        text = self.send_input.text()
        if (self.hex_send_chk.isChecked() or not text or len(text) > 255 or
                not text.isascii() or any(ord(c) < 32 or ord(c) > 126 for c in text) or
                len(self._io_test_lines) >= 100 or
                sum(len(x) for x in self._io_test_lines) + len(text) + 1 > 4096):
            self._append_log("[I/O TEST] Нужна ASCII-строка (без HEX), до 100 команд/4096 байт.\n",
                             color=self._pal["term_err"])
            return
        self._io_test_lines.append(text + "\n")
        self._append_log(f"[I/O TEST {len(self._io_test_lines)}] {text} (LF; не отправлено в COM)\n",
                         color=self._pal["term_info"])
        self.send_input.clear()

    def send_data(self):
        """Отправка данных (ASCII строка или HEX массив)."""
        text = self.send_input.text().strip()
        if not text or not self.serial_client.is_connected:
            return

        if self.hex_send_chk.isChecked():
            try:
                clean_hex = text.replace("0x", "").replace("0X", "").replace(" ", "").replace(",", "")
                payload = bytes.fromhex(clean_hex)
            except ValueError:
                self._append_log("[ERROR] Некорректный HEX формат!\n", color=self._pal["term_err"])
                return
            if not self.serial_client.send_bytes(payload):
                return
            self._append_log(f"[TX HEX] {payload.hex(' ').upper()}\n", color=self._pal["term_tx"])
        else:
            if not self.serial_client.send_text(text):
                return
            self._append_log(f"[TX] {text}\n", color=self._pal["term_tx"])

        self.send_input.clear()

    def shutdown(self) -> None:
        """Безопасно закрывает порт и останавливает фоновый поток при выходе."""
        self.serial_client.close_port()

    @Slot(bool)
    def _on_connection_changed(self, connected: bool):
        if connected:
            self.connect_btn.setText(tr("btn_disconnect"))
            self.connect_btn.setStyleSheet("background-color: #2E7D32; color: white;")
        else:
            self.connect_btn.setText(tr("btn_connect"))
            self.connect_btn.setStyleSheet("")

    @Slot(bytes)
    def _on_data_received(self, data: bytes):
        if self.hex_view_chk.isChecked():
            hex_str = data.hex(" ").upper()
            self._append_log(f"{hex_str} ", color=self._pal["term_rx"])
        else:
            text = data.decode("utf-8", errors="replace")
            self._append_log(text, color=self._pal["term_rx"])

    @Slot(str)
    def _on_error(self, err_msg: str):
        self._append_log(f"\n[SERIAL ERROR] {err_msg}\n", color=self._pal["term_err"])

    def _append_log(self, text: str, color: str | None = None):
        cursor = self.terminal_view.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        self.terminal_view.setTextCursor(cursor)
        self.terminal_view.setTextColor(QColor(color or self._pal["term_rx"]))
        self.terminal_view.insertPlainText(text)

        if self.autoscroll_chk.isChecked():
            self.terminal_view.moveCursor(QTextCursor.MoveOperation.End)

    def clear_terminal(self):
        self.terminal_view.clear()
