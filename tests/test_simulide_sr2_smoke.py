"""Preflight for the real SR2 smoke test. These do not run SimulIDE."""
from pathlib import Path

import pytest

from core.hex_utils import load_intel_hex
from core.emulator.simulide_controller import prepare_circuit
from core.emulator.simulide_inspector import inspect_circuit
from integrations.simulide_sr2.smoke import MCU, SOURCE, fixture, program, write_hex


def test_both_avr_programs_are_well_formed_and_different(tmp_path):
    a, b = tmp_path / "a.hex", tmp_path / "b.hex"
    write_hex(a, program(False))
    write_hex(b, program(True))
    original, _ = load_intel_hex(a, max_span_bytes=32768)
    inverse, _ = load_intel_hex(b, max_span_bytes=32768)
    assert len(original.todict()) == len(inverse.todict()) == 22
    assert original.todict() != inverse.todict()
    # AVR instructions are little endian. Verify GPIO direction and loop branch.
    words = [int.from_bytes(program(False)[i:i+2], "little") for i in range(0, 22, 2)]
    assert words == [0xE003, 0xB904, 0xB119, 0xFF12, 0xC003,
                     0xE003, 0xB905, 0xCFFA, 0xE000, 0xB905, 0xCFF7]


def test_fixture_prepares_from_pinned_sr2_source_when_available(tmp_path):
    source = Path(__file__).resolve().parents[1] / ".cache/simulide-sr2"
    if not (source / "resources/data/arduino/Uno/Uno.sim1").exists():
        pytest.skip("Pinned upstream checkout is not shipped with this repository")
    circuit = fixture(source, tmp_path)
    inventory = inspect_circuit(circuit)
    assert {SOURCE + "-outPin", MCU + "-PORTD2"} <= {
        pin for net in inventory["nets"] for pin in net["pins"]}
    firmware = tmp_path / "a.hex"
    write_hex(firmware, program(False))
    prepared = prepare_circuit(circuit, MCU, firmware, "atmega328p", tmp_path / "prepared.sim1")
    assert prepared["mcu"] == "atmega328p"
    assert prepared["firmware_sha256"]
