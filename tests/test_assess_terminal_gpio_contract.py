"""Selected physical-output contracts are narrower than firmware equivalence."""
from copy import deepcopy

from tests.test_diagnose_external_windows import _pair
from tools.assess_terminal_gpio_contract import assess, _observations


def test_missing_or_extra_gpio_transition_is_violation():
    signal = {'initial_level': 0, 'edges': [[.02, 1], [.06, 0]]}
    assert _observations(signal, .05, .10, 1, 0, .02)['observed']
    signal['edges'].append([.08, 1])
    assert not _observations(signal, .05, .10, 1, 0, .02)['observed']
    assert not _observations(signal, .05, .10, 0, 1, .02)['observed']
    assert not _observations({'initial_level': 0, 'edges': []}, .05, .10, 0, 1, .02)['observed']


def test_attested_selected_output_and_uart_timing(tmp_path):
    measured, report = _pair(tmp_path)
    for side, timestamp in (('original', 70_000_000_000),
                            ('reconstructed', 75_000_000_000)):
        report[f'serial_{side}_time_ps'] = [timestamp]
        report['runs'][0 if side == 'original' else 1]['response'][
            'serial_tx_time_ps_le64_hex'] = timestamp.to_bytes(8, 'little').hex()
    expected = [{'input_index': 0, 'before': 1, 'after': 0, 'uart_response': 'O'}]
    result = assess(measured, report, signal='logic.wire', transitions=expected,
                    max_latency_s=.02)
    assert result['status'] == 'diagnostic_only'
    assert result['sides']['original']['observed'] and result['sides']['reconstructed']['observed']
    assert result['selected_output_edge_times_within_tolerance'] is False
    assert result['equivalence_proven'] is False
    stale = deepcopy(report)
    stale['runs'][1]['response']['serial_tx_time_ps_le64_hex'] = (0).to_bytes(8, 'little').hex()
    assert assess(measured, stale, signal='logic.wire', transitions=expected,
                  max_latency_s=.02)['status'] == 'not_verified'
    assert assess(measured, report, signal='unmapped', transitions=expected,
                  max_latency_s=.02)['status'] == 'not_verified'
    lost_rx = deepcopy(measured)
    lost_rx['sides']['reconstructed']['input_at_decoder'] = False
    assert assess(lost_rx, report, signal='logic.wire', transitions=expected,
                  max_latency_s=.02)['status'] == 'not_verified'
