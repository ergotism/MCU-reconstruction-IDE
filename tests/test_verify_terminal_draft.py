"""Draft terminal commands never bypass observed startup evidence."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from tools import verify_terminal_draft as mod


@pytest.fixture
def setup(tmp_path, monkeypatch):
    circuit, original, candidate, runner = [tmp_path / x for x in
                                             ('circuit.sim1', 'original.hex', 'candidate.hex', 'runner')]
    for path in (circuit, original, candidate, runner):
        path.write_text('test')
    base = {'duration_s': 2.0, 'tolerance_s': .00002, 'inputs': [],
            'channels': {'mcu-TX': 'mcu-TX'},
            'serial': {'terminal_id': 'term', 'baudrate': 115200,
                       'capture_from_s': .01, 'required_outputs': ['ACK'],
                       'inputs': [{'time_s': .25, 'text': 'obsolete\n'}]}}
    monkeypatch.setattr(mod, 'inspect_circuit', lambda _: {'fixture': True})
    monkeypatch.setattr(mod, 'validate_scenario', lambda scenario, *_: deepcopy(scenario))
    calls = []
    def fake_compare(runner, circuit, circ_id, mcu, original, candidate, scenario, output):
        plan = json.loads(Path(scenario).read_text())
        calls.append(plan)
        output.mkdir(parents=True, exist_ok=True)
        (output / 'comparison.json').write_text(json.dumps({'report_path': str(output / 'report.json')}))
        (output / 'report.json').write_text(json.dumps({
            'uart_rx_delivery_original': {'complete': True},
            'uart_rx_delivery_reconstructed': {'complete': True}, 'mismatch_count': 1}))
        return {'status': 'mismatch', 'report_path': str(output / 'report.json')}
    monkeypatch.setattr(mod, 'compare', fake_compare)
    def fake_attested_plan(**kwargs):
        assert kwargs['marker'] == b'READY'
        assert kwargs['base']['serial']['capture_from_s'] == .01
        assert kwargs['comparisons'][0][1].name == 'baseline-scenario.json'
        assert kwargs['base']['serial']['required_outputs'] == ['ACK']
        plan = deepcopy(kwargs['base'])
        plan['serial']['inputs'] = [{'time_s': .31, 'text': 'G26 S1 P0\n'}]
        plan['duration_s'] = .66
        return plan, {'status': 'diagnostic_only', 'equivalence_proven': False,
                      'first_input_s': .31}
    monkeypatch.setattr(mod, 'attested_plan', fake_attested_plan)
    return (runner, circuit, original, candidate, base, tmp_path / 'output', calls)


def _run(setup, **changes):
    runner, circuit, original, candidate, base, output, _ = setup
    return mod.verify_terminal_draft(runner=runner, circuit=circuit, circ_id='mcu',
                                     mcu='atmega2560', original=original, candidate=candidate,
                                     base=base, commands=['G26 S1 P0\n'], marker='READY',
                                     output=output, **changes)


def test_automatic_baseline_uses_late_probe_and_final_only_attested_schedule(setup):
    frozen = deepcopy(setup[4])
    result = _run(setup)
    assert setup[4] == frozen
    baseline, final = setup[-1]
    assert baseline['serial']['inputs'] == [{'time_s': 1.9, 'text': '\n'}]
    assert baseline['serial']['capture_from_s'] == 0
    assert baseline['serial']['required_outputs'] == []
    assert final['serial']['inputs'] == [{'time_s': .31, 'text': 'G26 S1 P0\n'}]
    assert final['serial']['required_outputs'] == ['ACK']
    assert final['serial']['timing_tolerance_s'] == .00002
    assert final['serial']['timing_diagnostic_from_s'] == .31
    assert final['channels'] == frozen['channels']
    assert result['equivalence_proven'] is False
    assert Path(result['readiness_path']).is_file()


def test_missing_startup_marker_does_not_run_command_replay(setup, monkeypatch):
    def missing(**_):
        raise ValueError('Explicit startup marker missing')
    monkeypatch.setattr(mod, 'attested_plan', missing)
    with pytest.raises(ValueError, match='marker'):
        _run(setup)
    assert len(setup[-1]) == 1
    assert not (setup[5] / 'scenario.json').exists()


def test_incomplete_final_rx_is_not_reported_as_a_result(setup, monkeypatch):
    original_compare = mod.compare
    def missing_byte(*args):
        result = original_compare(*args)
        if args[-1].name == 'terminal-pair':
            path = Path(result['report_path'])
            report = json.loads(path.read_text())
            report['uart_rx_delivery_reconstructed']['complete'] = False
            path.write_text(json.dumps(report))
        return result
    monkeypatch.setattr(mod, 'compare', missing_byte)
    with pytest.raises(ValueError, match='RX delivery incomplete'):
        _run(setup)
    assert len(setup[-1]) == 2


@pytest.mark.parametrize('marker,commands', [('', ['G26\n']), ('R\n', ['G26\n']),
                                            ('READY', []), ('READY', ['G26\n'] * 101)])
def test_invalid_draft_fails_before_running_baseline(setup, marker, commands):
    runner, circuit, original, candidate, base, output, calls = setup
    with pytest.raises(ValueError):
        mod.verify_terminal_draft(runner=runner, circuit=circuit, circ_id='mcu',
                                  mcu='atmega2560', original=original, candidate=candidate,
                                  base=base, commands=commands, marker=marker, output=output)
    assert not calls
