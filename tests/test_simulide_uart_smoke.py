"""Static schematic preflight; does not simulate UART or prove convey15 behavior."""
from pathlib import Path
import pytest
from core.emulator.simulide_automation import SimulIDEAutomation, require_uart_transcript, validate_scenario
from core.emulator.simulide_inspector import inspect_circuit
from core.emulator.simulide_controller import SimulIDEError
from integrations.simulide_sr2.uart_smoke import MCU, TERM, fixture


def test_uart_expectations_are_ordered_non_overlapping_and_repeated():
    require_uart_transcript(b"READY\r\nG5: OK\r\nG6: OK\r\n", ["READY", "G5: OK", "G6: OK"])
    require_uart_transcript(b"OK\r\nOK\r\n", ["OK", "OK"])
    with pytest.raises(SimulIDEError, match="фрагмент #2"):
        require_uart_transcript(b"OK\r\n", ["OK", "OK"])
    with pytest.raises(SimulIDEError, match="фрагмент #2"):
        require_uart_transcript(b"G6: OK\r\nG5: OK\r\n", ["G5: OK", "G6: OK"])
    with pytest.raises(SimulIDEError, match="фрагмент #2"):
        require_uart_transcript(b"abcdef", ["abc", "bcd"])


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


def test_uart_requires_runner_capability_before_creating_output(tmp_path):
    import sys
    script = tmp_path / 'fake-runner'
    script.write_text('#!' + sys.executable + '\nimport json\n'
                      'print(json.dumps({"protocol":"mcu-ide-simulide-runner-v1",'
                      '"mcus":["atmega2560"],"fresh_instance":True,"simulated_time":True,'
                      '"digital_inputs":True,"vcd_capture":True}))\n')
    script.chmod(0o755)
    scenario = {'serial': {'terminal_id': TERM, 'baudrate': 115200, 'inputs': []}}
    with pytest.raises(SimulIDEError, match='UART'):
        SimulIDEAutomation(script).verify(tmp_path / 'no-circuit', MCU, 'atmega2560',
                                         tmp_path / 'a.hex', tmp_path / 'b.hex', scenario,
                                         tmp_path / 'output')
    assert not (tmp_path / 'output').exists()
