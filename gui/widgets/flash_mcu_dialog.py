"""Диалог записи (прошивки) .HEX/.BIN во Flash AVR-плат через avrdude с проверкой бутлоадера."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from PySide6.QtGui import QIntValidator
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout,
    QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPushButton, QVBoxLayout,
)

from core.config_manager import config
from core.hardware_manager import (
    AVR_PROGRAMMERS,
    HardwareManager,
    check_firmware_bootloader_safety,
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

BAUDRATES = [str(b) for b in STANDARD_BAUDRATES]


class FlashMcuDialog(QDialog):
    """Выбор файла прошивки, платы Arduino/AVR, порта, программатора и опций записи."""

    def __init__(
        self,
        parent=None,
        *,
        default_mcu: str | None = None,
        default_board: str | None = None,
        avrdude_found: bool = True,
        candidates: list[tuple[str, Path]] | None = None,
        confirm_before_accept: bool = True,
    ):
        super().__init__(parent)
        self.setWindowTitle(tr("flash_dialog_title"))
        self.resize(580, 440)
        self._confirm_before_accept = confirm_before_accept
        self._bootloader_size = 512
        self._last_safety: dict = {}

        root_lay = QVBoxLayout(self)

        if not avrdude_found:
            warn = QLabel(
                "⚠ Утилита avrdude не обнаружена. Укажите путь к ней в «Настройки → Тулчейн»."
            )
            warn.setWordWrap(True)
            warn.setStyleSheet("color: #F87171; font-weight: 600;")
            root_lay.addWidget(warn)

        form = QFormLayout()

        # Источник прошивки
        self.source_combo = QComboBox()
        for label, path in candidates or []:
            if path.is_file():
                self.source_combo.addItem(f"{label} ({path.name})", str(path))
        self.source_combo.addItem("Выбрать произвольный файл...", "")
        form.addRow("Источник:", self.source_combo)

        file_row = QHBoxLayout()
        self.file_input = QLineEdit()
        self.file_input.setPlaceholderText("Путь к .hex или .bin файлу...")
        btn_browse = QPushButton("Обзор...")
        btn_browse.clicked.connect(self._browse_file)
        file_row.addWidget(self.file_input, 1)
        file_row.addWidget(btn_browse)
        form.addRow("Файл:", file_row)

        # Плата / пресет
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

        # Программатор
        self.prog_combo = QComboBox()
        for code, label in AVR_PROGRAMMERS:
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

        # Опции записи
        self.verify_chk = QCheckBox("Проверить (verify) Flash после записи")
        self.verify_chk.setChecked(True)
        form.addRow("", self.verify_chk)

        self.no_auto_erase_chk = QCheckBox("Отключить полное стирание чипа (-D, для бутлоадеров)")
        self.no_auto_erase_chk.setChecked(True)
        form.addRow("", self.no_auto_erase_chk)

        self.touch_1200_chk = QCheckBox(tr("dump_touch_1200_chk"))
        self.touch_1200_chk.setChecked(False)
        form.addRow("", self.touch_1200_chk)

        self.allow_bl_chk = QCheckBox("Разрешить перезапись области бутлоадера (опасно!)")
        self.allow_bl_chk.setChecked(False)
        self.allow_bl_chk.setStyleSheet("color: #F59E0B;")
        form.addRow("", self.allow_bl_chk)

        root_lay.addLayout(form)

        # Статус проверки размера и бутлоадера
        self.safety_label = QLabel()
        self.safety_label.setWordWrap(True)
        self.safety_label.setStyleSheet("font-size: 11px; padding: 4px 0;")
        root_lay.addWidget(self.safety_label)

        root_lay.addStretch()

        btns = QHBoxLayout()
        btns.addStretch()
        self.btn_flash = QPushButton(tr("flash_start"))
        self.btn_flash.setEnabled(avrdude_found)
        self.btn_flash.clicked.connect(self._on_accept)
        btn_cancel = QPushButton(tr("btn_cancel"))
        btn_cancel.clicked.connect(self.reject)
        btns.addWidget(self.btn_flash)
        btns.addWidget(btn_cancel)
        root_lay.addLayout(btns)

        self.source_combo.currentIndexChanged.connect(self._on_source_changed)
        self.file_input.textChanged.connect(self._refresh_safety)
        self.board_combo.currentIndexChanged.connect(self._on_board_changed)
        self.mcu_combo.currentIndexChanged.connect(self._on_mcu_changed)
        self.prog_combo.currentIndexChanged.connect(self._on_prog_changed)

        self.refresh_ports()
        self._select_initial_board(default_board, default_mcu)
        self._on_source_changed()

    def _browse_file(self) -> None:
        fpath, _ = QFileDialog.getOpenFileName(
            self,
            "Выберите файл прошивки",
            "",
            "Intel HEX (*.hex *.ihex *.ihx);;Binary (*.bin);;All (*.*)",
        )
        if fpath:
            self.source_combo.blockSignals(True)
            self.source_combo.setCurrentIndex(self.source_combo.count() - 1)
            self.source_combo.blockSignals(False)
            self.file_input.setText(fpath)

    def _on_source_changed(self) -> None:
        path = str(self.source_combo.currentData() or "")
        if path:
            self.file_input.setText(path)
        self._refresh_safety()

    def _select_initial_board(self, default_board: str | None, default_mcu: str | None) -> None:
        if default_board:
            idx = self.board_combo.findData(default_board)
            if idx >= 0:
                self.board_combo.setCurrentIndex(idx)
                self._on_board_changed()
                return
        target = default_mcu or str(config.get("default_mcu", "atmega328p"))
        for bid, preset in ARDUINO_BOARD_PRESETS.items():
            if preset["mcu"] == target:
                idx = self.board_combo.findData(bid)
                if idx >= 0:
                    self.board_combo.setCurrentIndex(idx)
                    self._on_board_changed()
                    return
        self.board_combo.setCurrentIndex(self.board_combo.findData("custom_avr"))
        mcu_idx = self.mcu_combo.findData(target)
        if mcu_idx >= 0:
            self.mcu_combo.setCurrentIndex(mcu_idx)
        self._on_mcu_changed()

    def _set_baudrate(self, baud: int) -> None:
        idx = self.baud_combo.findData(int(baud))
        if idx >= 0:
            self.baud_combo.setCurrentIndex(idx)
        else:
            self.baud_combo.setEditText(str(int(baud)))

    def _on_board_changed(self) -> None:
        bid = str(self.board_combo.currentData() or "custom_avr")
        preset = ARDUINO_BOARD_PRESETS.get(bid)
        if not preset:
            self._on_prog_changed()
            return
        self.mcu_combo.blockSignals(True)
        mcu_idx = self.mcu_combo.findData(preset["mcu"])
        if mcu_idx >= 0:
            self.mcu_combo.setCurrentIndex(mcu_idx)
        self.mcu_combo.blockSignals(False)
        self._bootloader_size = int(preset.get("bootloader_size", 0))
        prog_idx = self.prog_combo.findData(preset["programmer"])
        if prog_idx >= 0:
            self.prog_combo.setCurrentIndex(prog_idx)
        self._set_baudrate(int(preset["baudrate"]))
        self.touch_1200_chk.setChecked(bool(preset.get("touch_1200_bps", False)))
        self.no_auto_erase_chk.setChecked(bool(preset.get("disable_auto_erase", is_bootloader_programmer(preset["programmer"]))))
        self._on_prog_changed()

    def _on_mcu_changed(self) -> None:
        mcu = str(self.mcu_combo.currentData() or "atmega328p")
        prof = MCU_PROFILES.get(mcu) or {}
        self._bootloader_size = int(prof.get("bootloader_size", 0))
        self._refresh_safety()

    def _on_prog_changed(self) -> None:
        prog = str(self.prog_combo.currentData() or "arduino")
        usb_mode = is_usb_programmer(prog)
        self.baud_combo.setEnabled(not usb_mode)
        self.touch_1200_chk.setEnabled(not usb_mode)
        if usb_mode:
            self.touch_1200_chk.setChecked(False)
        self.no_auto_erase_chk.setChecked(is_bootloader_programmer(prog))
        self._refresh_safety()

    def _refresh_safety(self) -> None:
        fpath = self.file_input.text().strip()
        if not fpath:
            self._last_safety = {}
            self.safety_label.setStyleSheet("color: #94A3B8; font-size: 11px;")
            self.safety_label.setText("Выберите .hex или .bin файл для проверки размера и бутлоадера.")
            return
        mcu = str(self.mcu_combo.currentData() or "atmega328p")
        prog = str(self.prog_combo.currentData() or "arduino")
        info = check_firmware_bootloader_safety(
            fpath, mcu, bootloader_size=self._bootloader_size, programmer=prog
        )
        self._last_safety = info
        if not info.get("ok"):
            self.safety_label.setStyleSheet("color: #F87171; font-size: 11px; font-weight: 600;")
            self.safety_label.setText(f"✖ {info.get('error')}")
        elif info.get("overlaps_bootloader"):
            self.safety_label.setStyleSheet("color: #F59E0B; font-size: 11px; font-weight: 600;")
            self.safety_label.setText(f"⚠ {info.get('warning')}")
        else:
            used = info["used_bytes"]
            app_lim = info["app_limit"]
            pct = (used / app_lim * 100.0) if app_lim > 0 else 0.0
            self.safety_label.setStyleSheet("color: #4ADE80; font-size: 11px;")
            self.safety_label.setText(
                f"✓ Образ готов: {used} Б из {app_lim} Б области приложения ({pct:.1f}%), "
                f"верхний адрес 0x{info['max_addr']:X}, бутлоадер ({info['bootloader_size']} Б) не затронут."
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
            "firmware_path": self.file_input.text().strip(),
            "port": port,
            "mcu_type": str(self.mcu_combo.currentData()),
            "bootloader_size": int(self._bootloader_size),
            "programmer": prog,
            "baudrate": self.selected_baudrate(),
            "verify": self.verify_chk.isChecked(),
            "disable_auto_erase": self.no_auto_erase_chk.isChecked(),
            "touch_1200_bps": self.touch_1200_chk.isChecked() and not is_usb_programmer(prog),
            "allow_bootloader_overwrite": self.allow_bl_chk.isChecked(),
        }

    def _on_accept(self) -> None:
        params = self.get_params()
        if not params["firmware_path"] or not Path(params["firmware_path"]).is_file():
            QMessageBox.warning(self, "Внимание", "Укажите существующий .hex или .bin файл прошивки.")
            return
        self._refresh_safety()
        if not self._last_safety.get("ok"):
            QMessageBox.critical(self, "Ошибка проверки", str(self._last_safety.get("error", "Файл не подходит.")))
            return
        if self._last_safety.get("overlaps_bootloader") and not params["allow_bootloader_overwrite"]:
            QMessageBox.warning(
                self,
                "Защита бутлоадера",
                str(self._last_safety["warning"]) + "\n\nЧтобы продолжить, отметьте «Разрешить перезапись области бутлоадера».",
            )
            return
        prog = params["programmer"]
        if not params["port"] and not is_usb_programmer(prog):
            QMessageBox.warning(self, "Внимание", "Выберите или введите COM/USB-порт.")
            return
        if not is_usb_programmer(prog):
            raw_b = self.baud_combo.currentText().strip()
            if not raw_b.isdigit() or not (MIN_BAUDRATE <= int(raw_b) <= MAX_BAUDRATE):
                QMessageBox.warning(
                    self, "Внимание", f"Скорость должна быть в диапазоне {MIN_BAUDRATE}..{MAX_BAUDRATE} бод."
                )
                return

        if self._confirm_before_accept:
            bl_warn = "\n\n⚠ ВНИМАНИЕ: РАЗРЕШЕНА ПЕРЕЗАПИСЬ БУТЛОАДЕРА!" if params["allow_bootloader_overwrite"] else ""
            baud_note = "" if is_usb_programmer(prog) else f" ({params['baudrate']} бод)"
            reply = QMessageBox.warning(
                self,
                "Подтверждение прошивки",
                f"Записать прошивку во Flash микроконтроллера?\n\n"
                f"Файл: {Path(params['firmware_path']).name}\n"
                f"Плата: {self.board_combo.currentText()}\n"
                f"MCU: {params['mcu_type']}\n"
                f"Программатор: {params['programmer']} @ {params['port']}{baud_note}{bl_warn}",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        self.accept()
