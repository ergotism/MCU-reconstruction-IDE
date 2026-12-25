"""The optional Uno UART jig must connect UART0, not a guessed Arduino pin."""
from pathlib import Path

import pytest

from core.emulator.simulide_automation import validate_scenario
from core.emulator.simulide_inspector import inspect_circuit
from integrations.simulide_sr2.uno_uart_fixture import MCU, TERM, fixture


def test_pinned_uno_uart_fixture_validates_selected_mcu(tmp_path):
    tree = Path(__file__).resolve().parents[1] / '.cache/simulide-sr2'
    if not (tree / 'resources/data/arduino/Uno/Uno.sim1').is_file():
        pytest.skip('Pinned SR2 source checkout required')
    circuit = fixture(tree, tmp_path)
    scenario = {'duration_s': .09, 'tolerance_s': .00002, 'inputs': [],
                'channels': {f'{MCU}-PORTD1': f'{MCU}-PORTD1'},
                'serial': {'terminal_id': TERM, 'baudrate': 115200, 'capture_from_s': 0,
                           'inputs': [{'time_s': .025, 'text': 'G5 S1000\n'}]}}
    plan = validate_scenario(scenario, inspect_circuit(circuit), MCU)
    assert plan['serial']['inputs'] == scenario['serial']['inputs']
    assert 'startpinid="mega328-109-PORTD0" endpinid="Tunnel-39-pin"' not in circuit.read_text()
