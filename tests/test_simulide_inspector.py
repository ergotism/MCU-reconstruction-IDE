from pathlib import Path

from core.emulator.simulide_inspector import discover_circuits, discover_example_circuits, inspect_circuit


def test_nested_arduino_inventory_nets_and_config(tmp_path):
    circuit = tmp_path / "board.sim1"
    circuit.write_text(
        '<circuit version="1.1.0-SR2" stepSize="1000000" animate="0" >\n'
        '<item itemtype="Subcircuit" CircId="Uno-13" label="Uno-13">\n'
        '<mainCompProps MainCompId="mega328-109" Frequency="16 MHz" Program="sketch.hex" '
        'Auto_Load="false" saveEepr="true" Wdt_enabled="false" eeprom="' + '255,' * 500 + '" />\n</item>\n'
        '<item itemtype="Led" CircId="Led-2" Color="Yellow" />\n'
        '<item itemtype="Resistor" CircId="Resistor-3" Resistance="330 Ω" />\n'
        '<item itemtype="Node" CircId="Node-4" />\n'
        '<item itemtype="Ground" CircId="Ground-5" />\n'
        '<item itemtype="Connector" uid="Connector-6" startpinid="Uno-13-13" '
        'endpinid="Node-4-0" />\n'
        '<item itemtype="Connector" uid="Connector-7" startpinid="Node-4-1" '
        'endpinid="Resistor-3-lPin" />\n'
        '<item itemtype="Connector" uid="Connector-8" startpinid="Resistor-3-rPin" '
        'endpinid="Led-2-rPin" />\n'
        '</circuit>\n', encoding="utf-8")
    (tmp_path / "sketch.hex").write_text(":00000001FF\n")
    result = inspect_circuit(circuit)
    assert result["circuit"]["version"] == "1.1.0-SR2"
    assert result["mcus"][0]["model"] == "mega328"
    assert result["mcus"][0]["configuration"]["saveEepr"] == "true"
    assert result["mcus"][0]["configuration"]["eeprom"]["length"] == 2000
    assert len(result["mcus"][0]["configuration"]["eeprom"]["sha256"]) == 64
    assert result["mcus"][0]["firmware_present"] is True
    assert result["component_counts"]["Connector"] == 3
    connected = result["mcu_pins"]["Uno-13"][0]
    assert connected["pin"] == "13"
    assert "Resistor-3-lPin" in connected["net_pins"]
    assert "Led-2-rPin" not in connected["net_pins"]  # resistor separates nets
    assert len(result["nets"]) == 2
    assert {"mcu": "Uno-13", "pin": "13", "component": "Led-2", "type": "Led",
            "path": "via Resistor-3"} in result["observation_hints"]
    assert result["scope_note"].startswith("Static")


def test_installed_examples_are_explicit_not_inferred_from_firmware(tmp_path):
    app = tmp_path / "install" / "bin" / "simulide.exe"
    app.parent.mkdir(parents=True)
    app.touch()
    folder = tmp_path / "install" / "examples" / "Arduino" / "blink"
    folder.mkdir(parents=True)
    example = folder / "blink.sim1"
    example.write_text("<circuit/>")
    assert discover_example_circuits(app) == [example]
    assert discover_example_circuits(tmp_path / "missing.exe") == []


def test_discovery_stays_inside_project_and_excludes_generated(tmp_path):
    project = tmp_path / "my_project"
    project.mkdir()
    own = project / "board.sim1"
    own.write_text("<circuit/>")
    nested = project / "schemas"
    nested.mkdir()
    (nested / "other.simu").write_text("<circuit/>")
    generated = project / "verification" / "simulide"
    generated.mkdir(parents=True)
    (generated / "original.sim1").write_text("<circuit/>")
    outside = tmp_path / "elsewhere.sim1"
    outside.write_text("<circuit/>")
    assert discover_circuits(project) == [own, nested / "other.simu"]
    assert discover_circuits(tmp_path / "missing") == []
