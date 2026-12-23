"""Static schematic preflight; does not simulate UART or prove convey15 behavior."""
from pathlib import Path
import pytest
from core.emulator.simulide_automation import validate_scenario
from core.emulator.simulide_inspector import inspect_circuit
from core.emulator.simulide_controller import SimulIDEError
from integrations.simulide_sr2.uart_smoke import MCU, TERM, fixture


def test_mega_uart_fixture_and_serial_plan(tmp_path):
    tree = Path(__file__).resolve().parents[1] / '.cache/simulide-sr2'
    if not (tree / 'resources/data/arduino/Mega/Mega.sim1').is_file():
        pytest.skip('Pinned SR2 source checkout required')
    scheme = fixture(tree, tmp_path)
    info = inspect_circuit(scheme)
    scenario = {'duration_s': .05, 'inputs': [], 'channels': {f'{MCU}-PORTE1': f'{MCU}-PORTE1'},
                'serial': {'terminal_id': TERM, 'baudrate': 115200,
                           'inputs': [{'time_s': .003, 'text': 'G5 S1000\n'}]}}
    plan = validate_scenario(scenario, info, MCU)
    assert plan['serial']['inputs'][0]['text'].endswith('\n')
    for net in info['nets']:
        if f'{MCU}-PORTE0' in net['pins']:
            assert 'Tunnel-54-pin' not in net['pins']
    scenario['serial']['terminal_id'] = 'SerialTerm-unknown'
    with pytest.raises(SimulIDEError, match='terminal_id'):
        validate_scenario(scenario, info, MCU)
