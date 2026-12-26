"""Full-byte attestation is required before attributing selected TX boundaries."""
from copy import deepcopy

from tools.segment_uart_tx_path import segment_uart_path, write_segmentation


def _pair():
    plan = {'duration_s': .4, 'tolerance_s': .00002, 'channels': {'wire': 'wire'},
            'inputs': [], 'serial': {'capture_from_s': 0,
                                     'inputs': [{'time_s': .1, 'text': 'A\n'},
                                                {'time_s': .2, 'text': 'B\n'}]}}
    measured = {'status': 'mismatch', 'schedule': plan, 'equivalence_proven': False, 'runner_sha256': 'r',
                'circuit_sha256': 'c', 'original_sha256': 'a', 'candidate_sha256': 'b',
                'mismatch_count': 1,
                'sides': {'original': {'input_at_decoder': True},
                          'reconstructed': {'input_at_decoder': True}}}
    report = {'scenario': plan, 'equivalence_proven': False, 'runner_binary_sha256': 'r',
              'circuit_source_sha256': 'c', 'mismatch_count': 1, 'runs': []}
    windows = {'status': 'diagnostic_only', 'equivalence_proven': False, 'rows': []}
    for command, start, end, fragment in ((0, 100_000_000_000, 200_000_000_000, b'OK'),
                                          (1, 200_000_000_000, 400_000_000_000, b'GO')):
        row = {'command_index': command, 'input_time_ps': start, 'window_end_ps': end}
        for side, extra in (('original', 0), ('reconstructed', 5_000_000_000)):
            t = (140_000_000_000 if command == 0 else 240_000_000_000) + extra
            row[side] = {'fragment_hex': fragment.hex(), 'start_ps': t, 'end_ps': t + 1_000_000}
        windows['rows'].append(row)
    for side, sha, extra in (('original', 'a', 0), ('reconstructed', 'b', 5_000_000_000)):
        decoded = [dict(module='USART0Rx', event='decoded', byte=b,
                        time_ps=t + extra) for b, t in zip(b'A\nB\n',
                        (110_000_000_000, 120_000_000_000,
                         210_000_000_000, 220_000_000_000))]
        reads = [dict(module='USART0Rx', event='read', byte=e['byte'],
                      time_ps=e['time_ps'] + 2_000_000) for e in decoded]
        rx = {'truncated': False, 'overrun_count': 0,
              'events': sorted(decoded + reads, key=lambda e: e['time_ps'])}
        times = [140_000_000_000 + extra, 140_001_000_000 + extra,
                 240_000_000_000 + extra, 240_001_000_000 + extra]
        tx = {'truncated': False, 'count': 4,
              'events': [dict(byte=b, time_ps=t - 3_000_000) for b, t in zip(b'OKGO', times)]}
        report[f'uart_rx_{side}'] = rx
        report[f'uart_tx_write_{side}'] = tx
        report[f'serial_{side}_hex'] = b'OKGO'.hex()
        report[f'serial_{side}_time_ps'] = times
        report['runs'].append({'request': {'firmware_sha256': sha},
                               'response': {'firmware_sha256': sha,
                                            'serial_tx_hex': b'OKGO'.hex(),
                                            'serial_tx_time_ps_le64_hex': b''.join(
                                                t.to_bytes(8, 'little') for t in times).hex(),
                                            'uart_rx_trace': deepcopy(rx),
                                            'uart_tx_write_trace': deepcopy(tx)}})
    return measured, report, windows


def test_full_path_is_bounded_and_differences_are_not_source_costs(tmp_path):
    measured, report, windows = _pair()
    result = write_segmentation(measured, report, windows, tmp_path / 'path.json')
    assert result['status'] == 'diagnostic_only' and result['equivalence_proven'] is False
    assert result['candidate_minus_original_ps'][0]['udr_read_to_tx_write_ps'] == 0
    assert result['candidate_minus_original_ps'][1]['first_fragment_tx_write_ps'] == 5_000_000_000
    assert result['sides']['original'][0]['last_udr_read_ps'] == 120_002_000_000
    assert 'no parser entry' in result['scope']
    assert (tmp_path / 'path.json').is_file()


def test_missing_byte_truncated_trace_or_stale_identity_never_yields_segmentation():
    for edit in (
        lambda m, r, w: r['uart_tx_write_original']['events'].pop(),
        lambda m, r, w: r['uart_tx_write_original'].update(truncated=True),
        lambda m, r, w: r['uart_rx_reconstructed'].update(overrun_count=1),
        lambda m, r, w: r.update(serial_reconstructed_hex=b'OKGX'.hex()),
        lambda m, r, w: w['rows'][0]['reconstructed'].update(start_ps=1),
        lambda m, r, w: r.update(runner_binary_sha256='stale'),
        lambda m, r, w: r['runs'][0]['response'].update(firmware_sha256='stale'),
        lambda m, r, w: r['runs'][0]['response'].update(serial_tx_time_ps_le64_hex=''),
    ):
        measured, report, windows = _pair()
        edit(measured, report, windows)
        assert segment_uart_path(measured, report, windows)['status'] == 'not_verified'


def test_attested_but_reversed_boundary_order_is_not_a_latency(tmp_path):
    measured, report, windows = _pair()
    tx = report['uart_tx_write_reconstructed']
    tx['events'][0]['time_ps'] = report['serial_reconstructed_time_ps'][0] + 1
    report['runs'][1]['response']['uart_tx_write_trace'] = deepcopy(tx)
    assert segment_uart_path(measured, report, windows)['status'] == 'not_verified'
    measured, report, windows = _pair()
    rx = report['uart_rx_original']
    rx['events'][3]['time_ps'] = 250_000_000_000  # final read after first response
    report['runs'][0]['response']['uart_rx_trace'] = deepcopy(rx)
    assert segment_uart_path(measured, report, windows)['status'] == 'not_verified'
