"""Диалог параметров чтения прошивки с микроконтроллера через avrdude."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QFormLayout, QHBoxLayout,
    QLabel, QMessageBox, QPushButton, QVBoxLayout,
)

from core.config_manager import config
from core.hardware_manager import HardwareManager
from core.i18n import tr
from core.mcu_profiles import MCU_PROFILES

PROGRAMMERS = [
    ("arduino", "arduino (Arduino / Optiboot bootloader)"),
    ("usbasp", "usbasp (USBasp ISP)"),
    ("avrispmkII", "avrispmkII (AVRISP mkII)"),
    ("stk500v1", "stk500v1 (Arduino as ISP / STK500v1)"),
    ("stk500v2", "stk500v2 (STK500v2)"),
    ("wiring", "wiring (Mega2560 bootloader)"),
    ("atmelice_isp", "atmelice_isp (Atmel-ICE ISP)"),
]

BAUDRATES = ["9600", "19200", "38400", "57600", "115200", "230400"]


class DumpMcuDialog(QDialog):
    """Выбор порта, МК, программатора и скорости для дампа Flash."""

    def __init__(self, parent=None, default_mcu: str | None = None, avrdude_found: bool = True):
        super().__init__(parent)
        self.setWindowTitle(tr("dump_dialog_title"))
        self.resize(480, 290)

        root_lay = QVBoxLayout(self)

        if not avrdude_found:
            warn = QLabel(
                "⚠ Утилита avrdude не обнаружена. Укажите путь к ней в «Настройки → Тулчейн»."
            )
            warn.setWordWrap(True)
            warn.setStyleSheet("color: #F87171; font-weight: 600;")
            root_lay.addWidget(warn)

        form = QFormLayout()

        port_row = QHBoxLayout()
        self.port_combo = QComboBox()
        self.port_combo.setEditable(True)
        self.port_combo.setMinimumWidth(200)
        btn_refresh = QPushButton("⟳")
        btn_refresh.setMaximumWidth(32)
        btn_refresh.setToolTip("Обновить список портов")
        btn_refresh.clicked.connect(self.refresh_ports)
        port_row.addWidget(self.port_combo, 1)
        port_row.addWidget(btn_refresh)
        form.addRow("Port:", port_row)

        self.mcu_combo = QComboBox()
        for key, prof in MCU_PROFILES.items():
            if prof.get("architecture") != "avr":
                continue
            self.mcu_combo.addItem(f"{prof.get('name', key)} [{key}]", key)
        target = default_mcu or str(config.get("default_mcu", "atmega328p"))
        mcu_idx = self.mcu_combo.findData(target)
        if mcu_idx >= 0:
            self.mcu_combo.setCurrentIndex(mcu_idx)
        form.addRow("MCU (AVR):", self.mcu_combo)

        self.prog_combo = QComboBox()
        for code, label in PROGRAMMERS:
            self.prog_combo.addItem(label, code)
        self.prog_combo.currentIndexChanged.connect(self._update_hint)
        form.addRow("Programmer:", self.prog_combo)

        self.baud_combo = QComboBox()
        for b in BAUDRATES:
            self.baud_combo.addItem(b)
        default_baud = str(config.get("default_baudrate", 115200))
        if self.baud_combo.findText(default_baud) < 0:
            self.baud_combo.addItem(default_baud)
        self.baud_combo.setCurrentText(default_baud)
        form.addRow("Baudrate:", self.baud_combo)

        self.check_security_chk = QCheckBox(tr("dump_check_security"))
        self.check_security_chk.setChecked(True)
        form.addRow("", self.check_security_chk)

        root_lay.addLayout(form)

        self.hint_label = QLabel()
        self.hint_label.setWordWrap(True)
        self.hint_label.setStyleSheet("font-size: 11px; color: #94A3B8;")
        root_lay.addWidget(self.hint_label)
        self._update_hint()

        root_lay.addStretch()

        btns = QHBoxLayout()
        btns.addStretch()
        self.btn_start = QPushButton(tr("dump_start"))
        self.btn_start.setEnabled(avrdude_found)
        self.btn_start.clicked.connect(self._on_accept)
        btn_cancel = QPushButton(tr("btn_cancel"))
        btn_cancel.clicked.connect(self.reject)
        btns.addWidget(self.btn_start)
        btns.addWidget(btn_cancel)
        root_lay.addLayout(btns)

        self.refresh_ports()

    def _update_hint(self) -> None:
        prog = self.prog_combo.currentData()
        if prog == "arduino":
            self.hint_label.setText(
                "Примечание: бутлоадер Arduino (Optiboot) часто возвращает 0x00 вместо "
                "реальных Lock/Fuse-битов. Для точной проверки защиты используйте ISP (usbasp / stk500v1)."
            )
        else:
            self.hint_label.setText(
                "Режим ISP позволяет достоверно считать Lock/Fuse-биты и полный образ Flash."
            )

    def refresh_ports(self) -> None:
        current = self.selected_port()
        self.port_combo.clear()
        for info in HardwareManager.list_serial_ports():
            dev = info["port"]
            desc = info.get("description") or ""
            tag = " ★" if info.get("is_arduino") else ""
            label = f"{dev} — {desc}{tag}" if desc and desc != dev else f"{dev}{tag}"
            self.port_combo.addItem(label, dev)
        if current:
            idx = self.port_combo.findData(current)
            if idx >= 0:
                self.port_combo.setCurrentIndex(idx)
            else:
                self.port_combo.setEditText(current)

    def selected_port(self) -> str:
        idx = self.port_combo.currentIndex()
        data = self.port_combo.itemData(idx) if idx >= 0 else None
        text = self.port_combo.currentText().strip()
        if data and (text == self.port_combo.itemText(idx)):
            return str(data)
        return text

    def get_params(self) -> dict:
        return {
            "port": self.selected_port(),
            "mcu_type": str(self.mcu_combo.currentData()),
            "programmer": str(self.prog_combo.currentData()),
            "baudrate": int(self.baud_combo.currentText()),
            "check_security": self.check_security_chk.isChecked(),
        }

    def _on_accept(self) -> None:
        port = self.selected_port()
        prog = str(self.prog_combo.currentData())
        if not port and prog != "usbasp":
            QMessageBox.warning(self, "Внимание", "Выберите или введите COM/USB-порт.")
            return
        if not port and prog == "usbasp":
            self.port_combo.setEditText("usb")
        self.accept()
