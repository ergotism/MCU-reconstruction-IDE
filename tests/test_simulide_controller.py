"""Tests for SimulIDE SR2's file-based (not TCP-based) integration."""
from pathlib import Path
from unittest.mock import patch

import pytest

from core.emulator.simulide_controller import (
    SimulIDEError, launch_circuit, list_mcus, prepare_circuit,
)


@pytest.fixture
def circuit(tmp_path):
    path = tmp_path / "board.sim1"
    path.write_text(
        '<circuit version="1.1.0-SR2" >\n'
        '<item itemtype="MCU" CircId="mega328-1" id="mega328" Frequency="16 MHz" '
        'Program="old.hex" Auto_Load="false" />\n'
        '<item itemtype="MCU" CircId="mega2560-2" id="mega2560" Program="other.hex" />\n'
        '<item itemtype="Led" CircId="Led-1" />\n</circuit>\n', encoding="utf-8")
    return path


@pytest.fixture
def firmware(tmp_path):
    path = tmp_path / 'new & "firmware".hex'
    path.write_text(":0100000000FF\n:00000001FF\n", encoding="ascii")
    return path


def test_inventory_and_copy_only_selected_mcu(circuit, firmware, tmp_path):
    assert [x["CircId"] for x in list_mcus(circuit)] == ["mega328-1", "mega2560-2"]
    before = circuit.read_bytes()
    result = prepare_circuit(circuit, "mega328-1", firmware, "atmega328p", tmp_path / "out.sim1")
    text = Path(result["circuit"]).read_text()
    assert 'Program="' + firmware.resolve().as_posix().replace('&', '&amp;').replace('"', '&quot;') + '"' in text
    assert 'Auto_Load="true"' in text
    assert 'Program="other.hex"' in text
    assert circuit.read_bytes() == before
    assert len(result["firmware_sha256"]) == 64


def test_other_mcu_relative_firmware_is_rebased(circuit, firmware, tmp_path):
    (tmp_path / "other.hex").write_text(":00000001FF\n")
    out = tmp_path / "copies" / "new.sim1"
    result = prepare_circuit(circuit, "mega328-1", firmware, "atmega328p", out)
    assert f'Program="{(tmp_path / "other.hex").as_posix()}"' in out.read_text()
    assert result["warnings"] == []


def test_missing_autoload_and_legacy_simu(circuit, firmware, tmp_path):
    circuit = circuit.rename(circuit.with_suffix(".simu"))
    circuit.write_text(circuit.read_text().replace(' Auto_Load="false"', ''))
    out = tmp_path / "out.simu"
    prepare_circuit(circuit, "mega328-1", firmware, "atmega328p", out)
    assert 'Auto_Load="true"' in out.read_text()
    assert 'Program="other.hex"' in out.read_text()


def test_old_simu_object_name_is_supported(firmware, tmp_path):
    circuit = tmp_path / "old.simu"
    circuit.write_text('<circuit type="simulide_0.1">\n'
                       '<item itemtype="Arduino Uno" id="Arduino Uno" '
                       'objectName="Arduino Uno-4" Mhz="16" Program="old.hex"/>\n'
                       '</circuit>\n')
    assert list_mcus(circuit)[0]["CircId"] == "Arduino Uno-4"
    out = tmp_path / "old-copy.simu"
    prepare_circuit(circuit, "Arduino Uno-4", firmware, "atmega328p", out)
    assert firmware.resolve().as_posix().replace('&', '&amp;').replace('"', '&quot;') in out.read_text()
    assert 'Auto_Load=' not in out.read_text()


def test_sr2_board_subcircuit_updates_nested_main_component(firmware, tmp_path):
    circuit = tmp_path / "uno.sim1"
    circuit.write_text(
        '<circuit version="1.1.0-SR2">\n'
        '<item itemtype="Subcircuit" CircId="Uno-13" label="Uno-13">\n'
        '<mainCompProps MainCompId="mega328-109" Frequency="16 MHz" '
        'Program="old.hex" Auto_Load="false" saveEepr="true" />\n'
        '</item>\n<item itemtype="Led" CircId="Led-1" />\n</circuit>\n', encoding="utf-8")
    assert list_mcus(circuit)[0]["CircId"] == "Uno-13"
    assert list_mcus(circuit)[0]["model"] == "mega328"
    out = tmp_path / "out.sim1"
    result = prepare_circuit(circuit, "Uno-13", firmware, "atmega328p", out)
    assert result["frequency"] == "16 MHz"
    assert 'Program="' + firmware.resolve().as_posix().replace('&', '&amp;').replace('"', '&quot;') + '"' in out.read_text()
    assert 'Auto_Load="true"' in out.read_text()
    assert circuit.read_text().count('Program="old.hex"') == 1
    with pytest.raises(SimulIDEError, match="ожидает"):
        prepare_circuit(circuit, "Uno-13", firmware, "atmega2560", tmp_path / "wrong.sim1")


def test_sr2_subcircuit_with_inner_mcu_circid_keeps_wrapper_id(firmware, tmp_path):
    circuit = tmp_path / "blink.sim1"
    circuit.write_text(
        '<circuit version="1.1.0-SR2">\n'
        '<item itemtype="Subcircuit" CircId="Uno-1" label="Arduino Uno">\n'
        '<mainCompProps itemtype="MCU" CircId="1_mega328-109" Frequency="16 MHz" '
        'Program="old.hex" Auto_Load="false" />\n</item>\n'
        '<item itemtype="Connector" uid="c-1" startpinid="Uno-1-13" endpinid="Led-2-lPin" />\n'
        '</circuit>\n')
    assert list_mcus(circuit)[0]["CircId"] == "Uno-1"
    assert list_mcus(circuit)[0]["model"] == "mega328"
    result = prepare_circuit(circuit, "Uno-1", firmware, "atmega328p", tmp_path / "out.sim1")
    assert result["circ_id"] == "Uno-1"
    assert 'Auto_Load="true"' in Path(result["circuit"]).read_text()


def test_wrong_mcu_and_ambiguous_circ_id_rejected(circuit, firmware, tmp_path):
    with pytest.raises(SimulIDEError, match="ожидает"):
        prepare_circuit(circuit, "mega2560-2", firmware, "atmega328p", tmp_path / "out.sim1")
    with pytest.raises(SimulIDEError, match="не найден"):
        prepare_circuit(circuit, "does-not-exist", firmware, "atmega328p", tmp_path / "out.sim1")
    circuit.write_text(circuit.read_text() + '<item itemtype="MCU" CircId="mega328-1" />\n')
    with pytest.raises(SimulIDEError, match="неоднозначен"):
        prepare_circuit(circuit, "mega328-1", firmware, "atmega328p", tmp_path / "out.sim1")


def test_invalid_inputs_do_not_write_output(circuit, tmp_path):
    bad = tmp_path / "bad.hex"
    bad.write_text("not hex")
    out = tmp_path / "out.sim1"
    with pytest.raises(Exception):
        prepare_circuit(circuit, "mega328-1", bad, "atmega328p", out)
    assert not out.exists()
    with pytest.raises(SimulIDEError, match="перезаписать"):
        prepare_circuit(circuit, "mega328-1", bad, "atmega328p", circuit)


def test_launch_passes_circuit_as_separate_argument_with_cwd(circuit, tmp_path):
    exe = tmp_path / "simulide.exe"
    exe.touch()
    with patch("core.emulator.simulide_controller.subprocess.Popen") as popen:
        launch_circuit(exe, circuit)
    args, kwargs = popen.call_args
    assert args[0] == [str(exe.resolve()), str(circuit.resolve())]
    assert kwargs["cwd"] == str(tmp_path)
    assert kwargs["stdin"] is not None
