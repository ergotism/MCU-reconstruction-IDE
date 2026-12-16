"""
Модуль асинхронного взаимодействия с UART / COM-портами через PySerial и PySide6.
Использует open_port / close_port, чтобы не перекрывать QObject.connect / disconnect.
"""

from __future__ import annotations

import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent

from PySide6.QtCore import QObject, QThread, Signal, Slot

try:
    import serial
    import serial.tools.list_ports
    HAS_PYSERIAL = True
except ImportError:
    serial = None  # type: ignore[assignment]
    HAS_PYSERIAL = False


@dataclass
class SerialConfig:
    """Конфигурация подключения к COM-порту."""
    port: str
    baudrate: int = 115200
    bytesize: int = 8
    parity: str = "N"
    stopbits: float = 1.0
    timeout: float = 0.1


class _SerialReaderWorker(QThread):
    """Фоновый рабочий поток для непрерывного чтения байтов из порта."""
    data_received = Signal(bytes)
    error_occurred = Signal(str)

    def __init__(self, ser_instance, parent=None):
        super().__init__(parent)
        self.ser = ser_instance
        self._running = True

    def run(self):
        while self._running and self.ser and self.ser.is_open:
            try:
                waiting = self.ser.in_waiting
                if waiting > 0:
                    raw = self.ser.read(waiting)
                    if raw:
                        self.data_received.emit(raw)
                else:
                    time.sleep(0.01)
            except Exception as e:
                if self._running:
                    self.error_occurred.emit(str(e))
                break

    def stop(self):
        self._running = False
        if self.isRunning() and QThread.currentThread() is not self:
            self.wait(1000)


class SerialClient(QObject):
    """Клиент управления Serial-портом для UI."""
    data_received = Signal(bytes)
    error_occurred = Signal(str)
    connection_changed = Signal(bool)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._ser = None
        self._worker: Optional[_SerialReaderWorker] = None
        self._config: Optional[SerialConfig] = None

    @property
    def is_connected(self) -> bool:
        return self._ser is not None and bool(self._ser.is_open)

    @classmethod
    def list_available_ports(cls) -> List[str]:
        """Возвращает список доступных COM / tty портов."""
        if not HAS_PYSERIAL or serial is None:
            return []
        try:
            ports = serial.tools.list_ports.comports()
            return [p.device for p in ports]
        except Exception:
            return []

    def open_port(self, config: SerialConfig) -> tuple[bool, str]:
        """Устанавливает соединение с COM-портом."""
        if not HAS_PYSERIAL or serial is None:
            return False, "Библиотека pyserial не установлена. Установите: pip install pyserial"

        self.close_port()
        ser_instance = None
        worker: Optional[_SerialReaderWorker] = None
        try:
            ser_instance = serial.Serial(
                port=config.port,
                baudrate=config.baudrate,
                bytesize=config.bytesize,
                parity=config.parity,
                stopbits=config.stopbits,
                timeout=config.timeout,
            )
            self._ser = ser_instance
            self._config = config

            worker = _SerialReaderWorker(self._ser, parent=self)
            worker.data_received.connect(self.data_received.emit)
            worker.error_occurred.connect(self._handle_worker_error)
            self._worker = worker
            worker.start()

            self.connection_changed.emit(True)
            return True, ""
        except Exception as e:
            if worker is not None:
                try:
                    worker.stop()
                except Exception:
                    pass
            if ser_instance is not None:
                try:
                    if ser_instance.is_open:
                        ser_instance.close()
                except Exception:
                    pass
            self._worker = None
            self._ser = None
            self._config = None
            return False, str(e)

    def close_port(self) -> None:
        """Разрывает текущее соединение и останавливает рабочий поток чтения."""
        was_active = self._worker is not None or self._ser is not None

        if self._worker is not None:
            worker = self._worker
            self._worker = None
            worker.stop()
            worker.deleteLater()

        if self._ser is not None:
            ser = self._ser
            self._ser = None
            try:
                if ser.is_open:
                    ser.close()
            except Exception:
                pass

        self._config = None
        if was_active:
            self.connection_changed.emit(False)

    @Slot(str)
    def _handle_worker_error(self, err_msg: str) -> None:
        """Обрабатывает ошибку фонового чтения: закрывает порт и уведомляет UI."""
        self.close_port()
        self.error_occurred.emit(err_msg)

    def send_bytes(self, payload: bytes) -> bool:
        """Отправляет массив сырых байт в открытый порт."""
        if not self.is_connected or self._ser is None:
            return False
        try:
            self._ser.write(payload)
            self._ser.flush()
            return True
        except Exception as e:
            self.error_occurred.emit(f"Ошибка отправки: {e}")
            return False

    def send_text(self, text: str, line_ending: str = "\r\n", encoding: str = "utf-8") -> bool:
        """Отправляет текстовую строку с переводом строки."""
        payload = (text + line_ending).encode(encoding)
        return self.send_bytes(payload)

    def send_hex(self, hex_str: str) -> bool:
        """Парсит и отправляет HEX-строку (например, 'AA BB 01 FF' или '0xAA, 0xBB')."""
        clean_hex = hex_str.replace("0x", "").replace("0X", "").replace(" ", "").replace(",", "")
        if not clean_hex:
            raise ValueError("Пустая HEX-строка.")
        payload = bytes.fromhex(clean_hex)
        return self.send_bytes(payload)
