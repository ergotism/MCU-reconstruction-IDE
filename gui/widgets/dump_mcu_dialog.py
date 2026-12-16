"""Диалог параметров чтения прошивки (Flash / EEPROM / Lock / Fuse) с AVR через avrdude."""

from __future__ import annotations

from PySide6.QtGui import QIntValidator
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QFormLayout, QHBoxLayout,
    QLabel, QMessageBox, QPushButton, QVBoxLayout,
)

from core.config_manager import config
from core.hardware_manager import (
    AVR_PROGRAMMERS,
    HardwareManager,
    is_bootloader_programmer,
    is_usb_programmer,
)
from core.i18n import tr
from core.mcu_profiles import (
    ARDUINO_BOARD_PRESETS,
    MAX_BAUDRATE,
    MCU_PROFILES,
    MIN_BAUDRATE,
    STANDARD_BAUDRATES,
)

PROGRAMMERS = list(AVR_PROGRAMMERS)
BAUDRATES = [str(b) for b in STANDARD_BAUDRATES]
F_CPU_OPTIONS: list[tuple[int, str]] = [
    (1_000_000, "1 MHz (внутр. RC / 8)"),
    (4_000_000, "4 MHz"),
    (8_000_000, "8 MHz (Pro Mini 3.3V / ATtiny85)"),
    (12_000_000, "12 MHz"),
    (16_000_000, "16 MHz (Uno / Nano / Mega / Leonardo)"),
    (20_000_000, "20 MHz"),
]


class DumpMcuDialog(QDialog):
    """Выбор платы, порта, МК, программатора, скорости (300..1 000 000) и опций дампа."""

    def __init__(
        self,
        parent=None,
        default_mcu: str | None = None,
        avrdude_found: bool = True,
        default_board: str | None = None,
    ):
        super().__init__(parent)
        self.setWindowTitle(tr("dump_dialog_title"))
        self.resize(540, 410)

        root_lay = QVBoxLayout(self)

        if not avrdude_found:
            warn = QLabel(
                "⚠ Утилита avrdude не обнаружена. Укажите путь к ней в «Настройки → Тулчейн»."
            )
            warn.setWordWrap(True)
            warn.setStyleSheet("color: #F87171; font-weight: 600;")
            root_lay.addWidget(warn)

        form = QFormLayout()

        # Пресет платы Arduino
        self.board_combo = QComboBox()
        for bid, preset in ARDUINO_BOARD_PRESETS.items():
            self.board_combo.addItem(preset["name"], bid)
        self.board_combo.addItem("Произвольный AVR (вручную)", "custom_avr")
        form.addRow("Плата / пресет:", self.board_combo)

        # Порт
        port_row = QHBoxLayout()
        self.port_combo = QComboBox()
        self.port_combo.setEditable(True)
        self.port_combo.setMinimumWidth(220)
        btn_refresh = QPushButton("⟳")
        btn_refresh.setMaximumWidth(32)
        btn_refresh.setToolTip("Обновить список портов")
        btn_refresh.clicked.connect(self.refresh_ports)
        port_row.addWidget(self.port_combo, 1)
        port_row.addWidget(btn_refresh)
        form.addRow("Port:", port_row)

        # MCU (только AVR)
        self.mcu_combo = QComboBox()
        for key, prof in MCU_PROFILES.items():
            if prof.get("architecture") != "avr":
                continue
            self.mcu_combo.addItem(f"{prof.get('name', key)} [{key}]", key)
        form.addRow("MCU (AVR):", self.mcu_combo)

        # Частота тактирования (используется далее при компиляции C++)
        self.fcpu_combo = QComboBox()
        for hz, label in F_CPU_OPTIONS:
            self.fcpu_combo.addItem(label, hz)
        form.addRow("Частота (F_CPU):", self.fcpu_combo)

        # Программатор
        self.prog_combo = QComboBox()
        for code, label in PROGRAMMERS:
            self.prog_combo.addItem(label, code)
        form.addRow("Programmer:", self.prog_combo)

        # Скорость 300..1 000 000 бод
        self.baud_combo = QComboBox()
        self.baud_combo.setEditable(True)
        self.baud_combo.setValidator(QIntValidator(MIN_BAUDRATE, MAX_BAUDRATE, self.baud_combo))
        self.baud_combo.setToolTip(f"Скорость UART ({MIN_BAUDRATE}..{MAX_BAUDRATE} бод)")
        for b in BAUDRATES:
            self.baud_combo.addItem(b, int(b))
        form.addRow("Baudrate:", self.baud_combo)

        # Опции
        self.check_security_chk = QCheckBox(tr("dump_check_security"))
        self.check_security_chk.setChecked(True)
        form.addRow("", self.check_security_chk)

        self.dump_eeprom_chk = QCheckBox(tr("dump_eeprom_chk"))
        self.dump_eeprom_chk.setChecked(False)
        form.addRow("", self.dump_eeprom_chk)

        self.touch_1200_chk = QCheckBox(tr("dump_touch_1200_chk"))
        self.touch_1200_chk.setChecked(False)
        form.addRow("", self.touch_1200_chk)

        root_lay.addLayout(form)

        self.hint_label = QLabel()
        self.hint_label.setWordWrap(True)
        self.hint_label.setStyleSheet("font-size: 11px; color: #94A3B8;")
        root_lay.addWidget(self.hint_label)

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

        self._bootloader_size = 512
        self.board_combo.currentIndexChanged.connect(self._on_board_changed)
        self.mcu_combo.currentIndexChanged.connect(self._on_mcu_changed)
        self.prog_combo.currentIndexChanged.connect(self._update_hint_and_controls)

        self.refresh_ports()
        self._select_initial_board(default_board, default_mcu)

    def _select_initial_board(self, default_board: str | None, default_mcu: str | None) -> None:
        if default_board:
            idx = self.board_combo.findData(default_board)
            if idx >= 0:
                self.board_combo.setCurrentIndex(idx)
                self._on_board_changed()
                return
        target_mcu = default_mcu or str(config.get("default_mcu", "atmega328p"))
        for bid, preset in ARDUINO_BOARD_PRESETS.items():
            if preset["mcu"] == target_mcu:
                idx = self.board_combo.findData(bid)
                if idx >= 0:
                    self.board_combo.setCurrentIndex(idx)
                    self._on_board_changed()
                    return
        self.board_combo.setCurrentIndex(self.board_combo.findData("custom_avr"))
        mcu_idx = self.mcu_combo.findData(target_mcu)
        if mcu_idx >= 0:
            self.mcu_combo.setCurrentIndex(mcu_idx)
        self._set_baudrate(int(config.get("default_baudrate", 115200)))
        self._update_hint_and_controls()

    def _set_baudrate(self, baud: int) -> None:
        idx = self.baud_combo.findData(int(baud))
        if idx >= 0:
            self.baud_combo.setCurrentIndex(idx)
        else:
            self.baud_combo.setEditText(str(int(baud)))

    def _set_fcpu(self, hz: int) -> None:
        idx = self.fcpu_combo.findData(int(hz))
        if idx >= 0:
            self.fcpu_combo.setCurrentIndex(idx)

    def _on_board_changed(self) -> None:
        bid = str(self.board_combo.currentData() or "custom_avr")
        preset = ARDUINO_BOARD_PRESETS.get(bid)
        if not preset:
            self._update_hint_and_controls()
            return
        self.mcu_combo.blockSignals(True)
        mcu_idx = self.mcu_combo.findData(preset["mcu"])
        if mcu_idx >= 0:
            self.mcu_combo.setCurrentIndex(mcu_idx)
        self.mcu_combo.blockSignals(False)

        self._set_fcpu(int(preset["f_cpu"]))
        prog_idx = self.prog_combo.findData(preset["programmer"])
        if prog_idx >= 0:
            self.prog_combo.setCurrentIndex(prog_idx)
        self._set_baudrate(int(preset["baudrate"]))
        self.touch_1200_chk.setChecked(bool(preset.get("touch_1200_bps", False)))
        self._bootloader_size = int(preset.get("bootloader_size", 0))
        self._update_hint_and_controls()

    def _on_mcu_changed(self) -> None:
        mcu = str(self.mcu_combo.currentData() or "atmega328p")
        prof = MCU_PROFILES.get(mcu) or {}
        if prof.get("f_cpu"):
            self._set_fcpu(int(prof["f_cpu"]))
        self._bootloader_size = int(prof.get("bootloader_size", 0))
        self.dump_eeprom_chk.setEnabled(int(prof.get("eeprom_size", 0)) > 0)
        self._update_hint_and_controls()

    def _update_hint_and_controls(self) -> None:
        prog = str(self.prog_combo.currentData() or "arduino")
        mcu = str(self.mcu_combo.currentData() or "atmega328p")
        prof = MCU_PROFILES.get(mcu) or {}
        usb_mode = is_usb_programmer(prog)

        self.baud_combo.setEnabled(not usb_mode)
        self.touch_1200_chk.setEnabled(not usb_mode)
        if usb_mode:
            self.touch_1200_chk.setChecked(False)

        eeprom_sz = int(prof.get("eeprom_size", 0))
        flash_kb = int(prof.get("flash_size", 0)) // 1024
        self.dump_eeprom_chk.setEnabled(eeprom_sz > 0)
        if eeprom_sz <= 0:
            self.dump_eeprom_chk.setChecked(False)

        notes: list[str] = [f"Память: Flash {flash_kb} КБ, EEPROM {eeprom_sz} Б."]
        if usb_mode:
            notes.append(f"Программатор '{prog}' работает напрямую по USB (при пустом порте будет использовано 'usb').")
        elif prog == "avr109":
            notes.append("ATmega32U4 (Caterina): включите «Сброс 1200 bps» — IDE автоматически найдёт порт бутлоадера.")
        elif prof.get("is_updi"):
            notes.append("ATmega4809 (UPDI): используются fuse0..fuse8 и LOCKBIT (0xC5 = разблокировано).")
        elif is_bootloader_programmer(prog):
            notes.append(
                "Бутлоадер Arduino (Optiboot/Wiring) часто возвращает 0x00 вместо реальных "
                "Lock/Fuse-битов. Для точной проверки защиты используйте ISP (usbasp / stk500v1)."
            )
        else:
            notes.append("Режим ISP позволяет достоверно считать Lock/Fuse-биты, EEPROM и полный образ Flash.")
        self.hint_label.setText(" ".join(notes))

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

    def selected_baudrate(self) -> int:
        raw = self.baud_combo.currentText().strip()
        try:
            val = int(raw)
        except ValueError:
            val = 115200
        return max(MIN_BAUDRATE, min(MAX_BAUDRATE, val))

    def get_params(self) -> dict:
        prog = str(self.prog_combo.currentData())
        port = self.selected_port()
        if not port and is_usb_programmer(prog):
            port = "usb"
        return {
            "board_id": str(self.board_combo.currentData() or "custom_avr"),
            "port": port,
            "mcu_type": str(self.mcu_combo.currentData()),
            "f_cpu": int(self.fcpu_combo.currentData() or 16_000_000),
            "bootloader_size": int(self._bootloader_size),
            "programmer": prog,
            "baudrate": self.selected_baudrate(),
            "check_security": self.check_security_chk.isChecked(),
            "dump_eeprom": self.dump_eeprom_chk.isChecked(),
            "touch_1200_bps": self.touch_1200_chk.isChecked() and not is_usb_programmer(prog),
        }

    def _on_accept(self) -> None:
        prog = str(self.prog_combo.currentData())
        port = self.selected_port()
        if not port and not is_usb_programmer(prog):
            QMessageBox.warning(self, "Внимание", "Выберите или введите COM/USB-порт.")
            return
        if not port and is_usb_programmer(prog):
            self.port_combo.setEditText("usb")
        if not is_usb_programmer(prog):
            raw_b = self.baud_combo.currentText().strip()
            if not raw_b.isdigit() or not (MIN_BAUDRATE <= int(raw_b) <= MAX_BAUDRATE):
                QMessageBox.warning(
                    self, "Внимание", f"Скорость должна быть в диапазоне {MIN_BAUDRATE}..{MAX_BAUDRATE} бод."
                )
                return
        self.accept()
