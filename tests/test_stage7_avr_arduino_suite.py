# tests/test_stage7_avr_arduino_suite.py
"""Тесты Этапа 5А: полная поддержка классических AVR Arduino, пресеты плат,
боды 300..1 000 000, 1200-bps touch, UPDI/ATmega4809, EEPROM, прошивка с защитой бутлоадера."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from intelhex import IntelHex

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from core.config_manager import config
from core.cpp_compiler import CppCompiler
from core.hardware_manager import (
    HardwareManager,
    check_firmware_bootloader_safety,
    compute_transfer_timeout,
    is_usb_programmer,
    validate_baudrate,
)
from core.mcu_profiles import (
    ARDUINO_BOARD_PRESETS,
    ATMEGA2560_VECTORS,
    ATMEGA328PB_VECTORS,
    ATMEGA32U4_VECTORS,
    ATMEGA4809_VECTORS,
    ATMEGA8_VECTORS,
    MAX_BAUDRATE,
    MCU_PROFILES,
    MIN_BAUDRATE,
    STANDARD_BAUDRATES,
    get_board_preset,
    list_board_presets,
    parse_updi_lock_bits,
)
from core.project_manager import ProjectManager
from core.toolchain_finder import ToolchainPaths


def _make_hex(path: Path, data_by_addr: dict[int, int] | None = None, fill: tuple[int, int] | None = None) -> Path:
    ih = IntelHex()
    if fill is not None:
        length, val = fill
        for i in range(length):
            ih[i] = val
    for addr, val in (data_by_addr or {}).items():
        ih[addr] = val
    ih.write_hex_file(str(path))
    return path


def test_baudrate_range_300_to_1000000():
    assert MIN_BAUDRATE == 300
    assert MAX_BAUDRATE == 1_000_000
    assert STANDARD_BAUDRATES[0] == 300
    assert STANDARD_BAUDRATES[-1] == 1_000_000
    assert list(STANDARD_BAUDRATES) == sorted(set(STANDARD_BAUDRATES))
    assert 31250 in STANDARD_BAUDRATES   # MIDI
    assert 250000 in STANDARD_BAUDRATES  # Marlin / Mega 2560

    assert validate_baudrate(300) == 300
    assert validate_baudrate("1000000") == 1_000_000
    assert validate_baudrate(57600) == 57600
    with pytest.raises(ValueError):
        validate_baudrate(110)
    with pytest.raises(ValueError):
        validate_baudrate(2_000_000)
    with pytest.raises(ValueError):
        validate_baudrate("fast")


def test_avr_profiles_vectors_and_board_presets():
    for mcu in (
        "atmega328p", "atmega328pb", "atmega168p", "atmega8",
        "atmega32u4", "atmega2560", "atmega1280", "atmega4809", "attiny85",
    ):
        assert mcu in MCU_PROFILES
        assert MCU_PROFILES[mcu]["architecture"] == "avr"

    assert len(ATMEGA2560_VECTORS) == 57
    assert ATMEGA2560_VECTORS[0x00E0] == "USART3_TX"
    assert ATMEGA2560_VECTORS[0x00B8] == "TIMER5_CAPT"
    assert len(ATMEGA8_VECTORS) == 19
    assert ATMEGA8_VECTORS[0x0002] == "INT0"
    assert len(ATMEGA328PB_VECTORS) == 45
    assert ATMEGA32U4_VECTORS[0x0028] == "USB_GEN"
    assert len(ATMEGA4809_VECTORS) == 40
    assert ATMEGA4809_VECTORS[0x0078] == "NVMCTRL_EE"

    # UPDI lock bits
    assert parse_updi_lock_bits(0xC5)["is_read_protected"] is False
    assert parse_updi_lock_bits(0x00)["is_read_protected"] is True

    # Пресеты плат
    assert get_board_preset("nano_old")["baudrate"] == 57600
    assert get_board_preset("pro_mini_3v3")["f_cpu"] == 8_000_000
    assert get_board_preset("mega_2560")["programmer"] == "wiring"
    assert get_board_preset("leonardo")["programmer"] == "avr109"
    assert get_board_preset("leonardo")["touch_1200_bps"] is True
    assert get_board_preset("nano_every")["mcu"] == "atmega4809"
    assert get_board_preset("nano_every")["programmer"] == "jtag2updi"
    assert get_board_preset("uno_wifi_r2")["programmer"] == "xplainedmini_updi"
    assert len(list_board_presets("atmega32u4")) >= 3
    for bid, p in ARDUINO_BOARD_PRESETS.items():
        assert p["mcu"] in MCU_PROFILES, bid
        assert MIN_BAUDRATE <= p["baudrate"] <= MAX_BAUDRATE


def test_dynamic_timeout_and_usb_programmers():
    t_uno = compute_transfer_timeout(32 * 1024, 115200, "arduino")
    t_mega = compute_transfer_timeout(256 * 1024, 115200, "wiring")
    t_mega_ver = compute_transfer_timeout(256 * 1024, 115200, "wiring", verify=True)
    assert t_uno >= 30
    assert t_mega > 60
    assert t_mega_ver > t_mega
    assert compute_transfer_timeout(256 * 1024, 300, "arduino") == 600

    for prog in ("usbasp", "avrispmkII", "atmelice_isp", "xplainedmini_updi", "usbtiny"):
        assert is_usb_programmer(prog) is True
    assert is_usb_programmer("arduino") is False

    hw = HardwareManager(avrdude_path="avrdude")
    cmd_usb = hw._base_cmd("m328p", "avrispmkII", "", 115200)
    assert "-P" in cmd_usb and cmd_usb[cmd_usb.index("-P") + 1] == "usb"
    assert "-b" not in cmd_usb

    cmd_ser = hw._base_cmd("m328p", "arduino", "COM3", 300)
    assert "-b" in cmd_ser and cmd_ser[cmd_ser.index("-b") + 1] == "300"


def test_validate_dump_accepts_short_sketch_on_mega2560(tmp_path: Path):
    # 256 КБ 0xFF, кроме 128 байт кода (> 99.9% 0xFF, но >= 32 значимых байт) -> валидный!
    ih = IntelHex()
    ih.puts(0, b"\x0c\x94" * 64)
    ih.puts(128, b"\xff" * (256 * 1024 - 128))
    mega_hex = tmp_path / "mega_short.hex"
    ih.write_hex_file(str(mega_hex))
    res = HardwareManager._validate_dump(mega_hex)
    assert res["is_valid"] is True
    assert res["non_ff_bytes"] == 128

    # Почти пустой 256 КБ (только 4 байта шума) -> отклонён
    ih2 = IntelHex()
    ih2.puts(0, b"\x01\x02\x03\x04")
    ih2.puts(4, b"\xff" * (64 * 1024 - 4))
    noise_hex = tmp_path / "noise.hex"
    ih2.write_hex_file(str(noise_hex))
    assert HardwareManager._validate_dump(noise_hex)["is_valid"] is False


def test_trigger_1200bps_touch_detects_new_bootloader_port():
    snaps = iter([
        ["COM4"],
        [],
        ["COM5"],
    ])
    fake_serial_cm = MagicMock()
    fake_ser = MagicMock()
    fake_serial_cm.__enter__.return_value = fake_ser

    with patch("core.hardware_manager.serial.Serial", return_value=fake_serial_cm) as m_ser, \
         patch("core.hardware_manager.time.sleep"):
        res = HardwareManager.trigger_1200bps_touch(
            "COM4", wait_timeout=2.0, poll_interval=0.01, port_lister=lambda: next(snaps)
        )

    assert res["success"] is True
    assert res["port"] == "COM5"
    assert res["switched"] is True
    m_ser.assert_called_once_with(port="COM4", baudrate=1200, timeout=0.5)
    assert fake_ser.dtr is False


def test_read_fuses_atmega8_and_atmega4809(tmp_path: Path):
    hw = HardwareManager(avrdude_path="avrdude")
    seen_cmds = []

    def fake_run(cmd, **_kw):
        seen_cmds.append(cmd)
        for i, a in enumerate(cmd):
            if a == "-U" and i + 1 < len(cmd):
                mem, _, rest = cmd[i + 1].partition(":")
                out_f = rest[2:].rsplit(":", 1)[0]
                Path(out_f).write_text("0xc5\n" if mem == "lock" else "0x01\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with patch("core.hardware_manager.subprocess.run", side_effect=fake_run):
        r8 = hw.read_mcu_security_and_fuses("COM3", mcu_type="atmega8", programmer="usbasp", include_fuses=True)
        r4809 = hw.read_mcu_security_and_fuses("COM4", mcu_type="atmega4809", programmer="jtag2updi", include_fuses=True)

    assert r8["success"] is True
    assert set(r8["fuses"]) == {"lfuse", "hfuse"}
    assert "efuse" not in " ".join(seen_cmds[0])

    assert r4809["success"] is True
    assert r4809["security_info"]["is_read_protected"] is False
    assert "fuse0" in r4809["fuses"] and "fuse8" in r4809["fuses"]


def test_dump_eeprom_and_flash_firmware_bootloader_guard(tmp_path: Path):
    hw = HardwareManager(avrdude_path="avrdude")

    # EEPROM вся 0xFF -> всё равно валидна
    ee_path = tmp_path / "ee.hex"

    def fake_ee(cmd, **_kw):
        _make_hex(ee_path, fill=(64, 0xFF))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with patch("core.hardware_manager.subprocess.run", side_effect=fake_ee):
        r_ee = hw.dump_eeprom("COM3", ee_path, mcu_type="atmega328p")
    assert r_ee["success"] is True
    assert r_ee["is_all_ff"] is True
    assert r_ee["total_bytes"] == 64

    # Прошивка, перекрывающая бутлоадер Uno (0x7E00..0x7FFF)
    big_hex = tmp_path / "overlaps_bl.hex"
    _make_hex(big_hex, {0x0000: 0x0C, 0x7F00: 0x94})
    safe = check_firmware_bootloader_safety(big_hex, "atmega328p", bootloader_size=512, programmer="arduino")
    assert safe["ok"] is True
    assert safe["overlaps_bootloader"] is True

    # Без allow_bootloader_overwrite блокируется до запуска avrdude
    r_blk = hw.flash_firmware("COM3", big_hex, mcu_type="atmega328p", programmer="arduino")
    assert r_blk["success"] is False
    assert r_blk["overlaps_bootloader"] is True

    # Прошивка > Flash size блокируется всегда
    huge_bin = tmp_path / "huge.bin"
    huge_bin.write_bytes(b"\x00" * (40 * 1024))
    assert hw.flash_firmware("COM3", huge_bin, mcu_type="atmega328p", allow_bootloader_overwrite=True)["success"] is False

    # Валидная прошивка с bootloader-программатором -> добавляет -D, без -V при verify=True
    ok_hex = _make_hex(tmp_path / "ok.hex", {0: 0x0C, 1: 0x94, 2: 0x34, 3: 0x00})
    captured = {}

    def fake_flash(cmd, **kw):
        captured["cmd"] = cmd
        captured["timeout"] = kw.get("timeout")
        return subprocess.CompletedProcess(cmd, 0, "done", "")

    with patch("core.hardware_manager.subprocess.run", side_effect=fake_flash):
        r_ok = hw.flash_firmware("COM3", ok_hex, mcu_type="atmega2560", programmer="wiring", baudrate=115200, verify=True)
    assert r_ok["success"] is True
    assert "-D" in captured["cmd"]
    assert "-V" not in captured["cmd"]
    assert any(a.startswith("flash:w:") and a.endswith(":i") for a in captured["cmd"])


def test_cpp_compiler_uses_profile_and_explicit_f_cpu(tmp_path: Path):
    fake_gpp = tmp_path / "avr-g++"
    fake_gpp.write_text("#!/bin/sh\n")
    fake_oc = tmp_path / "avr-objcopy"
    fake_oc.write_text("#!/bin/sh\n")
    comp = CppCompiler(toolchain=ToolchainPaths(avr_gpp=fake_gpp, avr_objcopy=fake_oc))

    cmds = []

    def fake_run(cmd, **_kw):
        cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with patch("core.cpp_compiler.subprocess.run", side_effect=fake_run):
        comp.compile_cpp("int main(){}", tmp_path / "a.hex", mcu_type="attiny85")
        comp.compile_cpp("int main(){}", tmp_path / "b.hex", mcu_type="atmega328p", f_cpu=8_000_000)

    assert "-DF_CPU=8000000UL" in cmds[0]
    assert "-mmcu=attiny85" in cmds[0]
    assert "-DF_CPU=8000000UL" in cmds[2]


def test_project_manager_eeprom_and_gui_dialogs(tmp_path: Path):
    from PySide6.QtWidgets import QApplication
    from gui.main_window import MainWindow
    from gui.widgets.dump_mcu_dialog import DumpMcuDialog
    from gui.widgets.flash_mcu_dialog import FlashMcuDialog
    from gui.widgets.serial_dock import STANDARD_BAUDRATES as SD_BAUDS
    from gui.widgets.settings_dialog import SettingsDialog

    assert SD_BAUDS[0] == "300" and SD_BAUDS[-1] == "1000000"

    pm = ProjectManager(tmp_path / "ws")
    pm.create_project("EEProj", "atmega32u4", board_id="leonardo", f_cpu=16_000_000)
    ee_src = _make_hex(tmp_path / "ee.hex", {0: 0x42})
    saved, sha = pm.save_eeprom_dump(ee_src)
    assert saved.is_file() and len(sha) == 64
    assert pm.get_eeprom_path() == saved

    app = QApplication.instance() or QApplication([])
    orig_path, orig_data = config.config_path, dict(config.settings)
    try:
        config.config_path = tmp_path / "settings.json"
        config.settings = dict(orig_data)
        config.save()

        # SettingsDialog сохраняет 300 бод
        sd = SettingsDialog()
        idx_300 = sd.baud_combo.findData(300)
        assert idx_300 >= 0
        sd.baud_combo.setCurrentIndex(idx_300)
        sd.save_and_close()
        assert config.get("default_baudrate") == 300

        with patch.object(HardwareManager, "list_serial_ports", return_value=[
            {"port": "COM9", "description": "Arduino Leonardo", "is_arduino": True}
        ]):
            # DumpMcuDialog пресет Pro Mini 3.3V -> 8 MHz, 57600
            dd = DumpMcuDialog(avrdude_found=True, default_board="pro_mini_3v3")
            p = dd.get_params()
            assert p["mcu_type"] == "atmega328p"
            assert p["f_cpu"] == 8_000_000
            assert p["baudrate"] == 57600
            assert dd.baud_combo.itemText(0) == "300"
            assert dd.baud_combo.itemText(dd.baud_combo.count() - 1) == "1000000"
            # Переключение на Leonardo -> avr109 + touch_1200_bps
            dd.board_combo.setCurrentIndex(dd.board_combo.findData("leonardo"))
            pl = dd.get_params()
            assert pl["mcu_type"] == "atmega32u4"
            assert pl["programmer"] == "avr109"
            assert pl["touch_1200_bps"] is True
            # Переключение на Uno WiFi Rev2 -> USB программатор -> port='usb' при пустом поле
            dd.port_combo.setEditText("")
            dd.board_combo.setCurrentIndex(dd.board_combo.findData("uno_wifi_r2"))
            pu = dd.get_params()
            assert pu["programmer"] == "xplainedmini_updi"
            assert pu["port"] == "usb"
            assert dd.baud_combo.isEnabled() is False
            dd.close()

            # FlashMcuDialog
            ok_hex = _make_hex(tmp_path / "blink.hex", {0: 0x0C, 1: 0x94})
            fd = FlashMcuDialog(
                avrdude_found=True,
                default_board="mega_2560",
                candidates=[("Скомпилированный C++", ok_hex)],
                confirm_before_accept=False,
            )
            fp = fd.get_params()
            assert fp["mcu_type"] == "atmega2560"
            assert fp["programmer"] == "wiring"
            assert fp["disable_auto_erase"] is True
            assert fp["verify"] is True
            assert "✓" in fd.safety_label.text()
            fd.close()

        win = MainWindow(toolchain=ToolchainPaths(), workspace_dir=tmp_path / "ws2")
        assert hasattr(win, "act_t_flash") and hasattr(win, "act_m_flash")
        win.close()
        app.processEvents()
    finally:
        config.config_path = orig_path
        config.settings = orig_data
