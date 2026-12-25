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
            'uart_rx_delivery_reconstructed': {'complete': True}, 'mismatch_count': 1,
            'serial_original_hex': b'READYACK'.hex(),
            'serial_reconstructed_hex': b'READYACK'.hex(),
            'serial_original_time_ps': [100_000_000_000 + i * 1_000_000_000 for i in range(5)] +
                                       [320_000_000_000, 321_000_000_000, 322_000_000_000],
            'serial_reconstructed_time_ps': [110_000_000_000 + i * 1_000_000_000 for i in range(5)] +
                                            [330_000_000_000, 331_000_000_000, 332_000_000_000],
            'uart_rx_enable_original': {'truncated': False, 'events': [
                {'module': 'USART0', 'enabled': True, 'time_ps': 90_000_000_000}]},
            'uart_rx_enable_reconstructed': {'truncated': False, 'events': [
                {'module': 'USART0', 'enabled': True, 'time_ps': 95_000_000_000}]}}))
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
    assert result['final_startup']['sides']['original']['marker_end_ps'] == 104_000_000_000
    assert Path(result['final_startup_path']).is_file()


def test_opt_in_response_window_is_per_command_and_not_a_parser_cost(setup):
    runner, circuit, original, candidate, base, output, _ = setup
    result = mod.verify_terminal_draft(
        runner=runner, circuit=circuit, circ_id='mcu', mcu='atmega2560',
        original=original, candidate=candidate, base=base,
        commands=['G26 S1 P0\n'], marker='READY', output=output,
        response_fragments=['ACK'])
    evidence = result['command_response_windows']
    assert evidence['equivalence_proven'] is False
    assert evidence['rows'][0]['candidate_minus_reference_start_ps'] == 10_000_000_000
    assert evidence['rows'][0]['input_time_ps'] == 310_000_000_000
    assert json.loads((output / 'command-response-windows.json').read_text()) == evidence


@pytest.mark.parametrize('side,change', [
    ('original', 'missing_marker'), ('reconstructed', 'late_marker'),
    ('original', 'missing_rxen'), ('reconstructed', 'rxen_disabled'),
    ('original', 'rxen_history_truncated'),
    ('reconstructed', 'rxen_disabled_at_input')])
def test_final_replay_rechecks_both_startup_boundaries(setup, monkeypatch, side, change):
    original_compare = mod.compare
    def changed(*args):
        result = original_compare(*args)
        if args[-1].name == 'terminal-pair':
            path = Path(result['report_path'])
            report = json.loads(path.read_text())
            if change == 'missing_marker':
                report[f'serial_{side}_hex'] = b'NOTRDACK'.hex()
            elif change == 'late_marker':
                report[f'serial_{side}_time_ps'][4] = 319_000_000_000
            elif change == 'missing_rxen':
                report[f'uart_rx_enable_{side}']['events'] = []
            elif change == 'rxen_history_truncated':
                report[f'uart_rx_enable_{side}']['truncated'] = True
            else:
                report[f'uart_rx_enable_{side}']['events'].append(
                    {'module': 'USART0', 'enabled': False,
                     'time_ps': 310_000_000_000 if change == 'rxen_disabled_at_input'
                                else 200_000_000_000})
            path.write_text(json.dumps(report))
        return result
    monkeypatch.setattr(mod, 'compare', changed)
    with pytest.raises(ValueError, match=f'Final replay startup {side} NOT_VERIFIED'):
        _run(setup)
    assert not (setup[5] / 'final-startup.json').exists()


def test_missing_or_wrong_window_response_is_not_verified(setup, monkeypatch):
    original_compare = mod.compare
    def wrong_window(*args):
        result = original_compare(*args)
        if args[-1].name == 'terminal-pair':
            path = Path(result['report_path'])
            report = json.loads(path.read_text())
            report['serial_reconstructed_time_ps'] = report['serial_reconstructed_time_ps'][:5] + [300_000_000_000] * 3
            path.write_text(json.dumps(report))
        return result
    monkeypatch.setattr(mod, 'compare', wrong_window)
    with pytest.raises(ValueError, match='Command 0 reconstructed response NOT_VERIFIED'):
        _run(setup, response_fragments=['ACK'])
    assert not (setup[5] / 'command-response-windows.json').exists()


def test_duplicate_fragment_in_one_window_is_ambiguous(setup, monkeypatch):
    original_compare = mod.compare
    def duplicate(*args):
        result = original_compare(*args)
        if args[-1].name == 'terminal-pair':
            path = Path(result['report_path'])
            report = json.loads(path.read_text())
            report['serial_original_hex'] = b'READYACKACK'.hex()
            report['serial_original_time_ps'] += [323_000_000_000 + n * 1_000_000_000
                                                  for n in range(3)]
            path.write_text(json.dumps(report))
        return result
    monkeypatch.setattr(mod, 'compare', duplicate)
    with pytest.raises(ValueError, match='Command 0 original response NOT_VERIFIED'):
        _run(setup, response_fragments=['ACK'])


@pytest.mark.parametrize('fragments', [[], ['ACK', 'ACK'], [''], ['\x00'], [42]])
def test_invalid_response_fragments_fail_before_baseline(setup, fragments):
    with pytest.raises(ValueError, match='response fragment'):
        _run(setup, response_fragments=fragments)
    assert not setup[-1]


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
