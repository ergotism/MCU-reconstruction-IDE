"""RX decoder/UDR-read boundaries do not claim parser timing or causality."""
from copy import deepcopy

from tests.test_diagnose_external_windows import _pair
from tools.assess_terminal_gpio_contract import assess
from tools.segment_terminal_gpio_latency import segment, write_segmentation


def _attested(tmp_path):
    measured, report = _pair(tmp_path)
    for side, timestamp, decoded_time, read_time in (
        ('original', 70_000_000_000, 52_000_000_000, 53_000_000_000),
        ('reconstructed', 75_000_000_000, 52_000_000_000, 57_000_000_000),
    ):
        report[f'serial_{side}_time_ps'] = [timestamp]
        reply = report['runs'][0 if side == 'original' else 1]['response']
        reply['serial_tx_time_ps_le64_hex'] = timestamp.to_bytes(8, 'little').hex()
        trace = {'decoded_count': 1, 'read_count': 1, 'overrun_count': 0,
                 'truncated': False, 'events': [
                     {'module': 'USART0Rx', 'event': 'decoded', 'byte': 88,
                      'overrun': False, 'pending': 1, 'time_ps': decoded_time},
                     {'module': 'USART0Rx', 'event': 'read', 'byte': 88,
                      'overrun': False, 'pending': 0, 'time_ps': read_time},
                 ]}
        reply['uart_rx_trace'] = trace
        report[f'uart_rx_{side}'] = trace
    result = assess(measured, report, signal='logic.wire', transitions=[
        {'input_index': 0, 'before': 1, 'after': 0, 'uart_response': 'O'}],
        max_latency_s=.02)
    assert result['status'] == 'diagnostic_only'
    return measured, report, result


def test_rx_read_and_output_intervals_are_not_source_costs(tmp_path):
    measured, report, assessment = _attested(tmp_path)
    result = write_segmentation(measured, report, assessment, tmp_path / 'segments.json')
    assert result['status'] == 'diagnostic_only' and not result['equivalence_proven']
    assert result['sides']['original'][0]['last_hardware_udr_read_s'] == .053
    assert round(result['candidate_minus_original'][0]['decoder_to_udr_read_s'], 3) == .004
    assert 'NOT application parser' in result['scope']
    assert (tmp_path / 'segments.json').is_file()


def test_stale_or_partial_rx_history_never_becomes_timing_evidence(tmp_path):
    measured, report, assessment = _attested(tmp_path)
    for edit in (
        lambda m, r, a: r['runs'][0]['response']['uart_rx_trace']['events'].pop(),
        lambda m, r, a: r['uart_rx_reconstructed']['events'][1].update(time_ps=49_000_000_000),
        lambda m, r, a: r['runs'][1]['response']['uart_rx_trace'].update(overrun_count=1),
        lambda m, r, a: a['vcd_sha256'].update(original='0' * 64),
        lambda m, r, a: m['sides']['original'].update(input_at_decoder=False),
    ):
        mm, rr, aa = deepcopy((measured, report, assessment))
        edit(mm, rr, aa)
        assert segment(mm, rr, aa)['status'] == 'not_verified'
