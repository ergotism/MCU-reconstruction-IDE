"""
Модуль асинхронного взаимодействия с UART / COM-портами через PySerial и PySide6.
"""

import sys
import time
from pathlib import Path
from dataclasses import dataclass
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

    def __init__(self, ser_instance):
        super().__init__()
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
        self.wait(500)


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
        return self._ser is not None and self._ser.is_open

    @classmethod
    def list_available_ports(cls) -> List[str]:
        """Возвращает список доступных COM / tty портов."""
        if not HAS_PYSERIAL:
            return ["COM1 (Mock)", "COM2 (Mock)"]
        try:
            ports = serial.tools.list_ports.comports()
            return [p.device for p in ports]
        except Exception:
            return []

    def connect(self, config: SerialConfig) -> tuple[bool, str]:
        """Устанавливает соединение с COM-портом."""
        if not HAS_PYSERIAL:
            return False, "Библиотека pyserial не установлена. Установите: pip install pyserial"

        self.disconnect()
        try:
            self._ser = serial.Serial(
                port=config.port,
                baudrate=config.baudrate,
                bytesize=config.bytesize,
                parity=config.parity,
                stopbits=config.stopbits,
                timeout=config.timeout
            )
            self._config = config

            # Запуск фонового потока чтения
            self._worker = _SerialReaderWorker(self._ser)
            self._worker.data_received.connect(self.data_received.emit)
            self._worker.error_occurred.connect(self._handle_worker_error)
            self._worker.start()

            self.connection_changed.emit(True)
            return True, ""
        except Exception as e:
            self._ser = None
            return False, str(e)

    def disconnect(self):
        """Разрывает текущее соединение."""
        if self._worker:
            self._worker.stop()
            self._worker = None

        if self._ser and self._ser.is_open:
            try:
                self._ser.close()
            except Exception:
                pass
        self._ser = None
        self.connection_changed.emit(False)

    def send_bytes(self, payload: bytes) -> bool:
        """Отправляет массив сырых байт в открытый порт."""
        if not self.is_connected or not self._ser:
            return False
        try:
            self._ser.write(payload)
            self._ser.flush()
            return True
        except Exception as e:
            self.error_occurred.emit(f"Ошибка отправки: {e}")
            