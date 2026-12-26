"""Complete, attested RX ISR intervals can bound (not explain) UART latency."""
from copy import deepcopy

import pytest

from tests.test_segment_uart_tx_path import _pair
from tools.measure_uart_rx_irq_window import measure_rx_irq_window, write_rx_irq_window


def _with_irq():
    measured, report, windows = _pair()
    for side, run in zip(('original', 'reconstructed'), report['runs']):
        begin = (120_002_000_000 if side == 'original' else 125_002_000_000)
        irq = {'truncated': False, 'entry_count': 1, 'exit_count': 1,
               'events': [
                   {'event': 'entry', 'name': 'USART0_R', 'vector_word': 0x32,
                    'time_ps': begin - 1_000_000},
                   {'event': 'exit', 'name': 'USART0_R', 'vector_word': 0x32,
                    'time_ps': begin + 2_000_000}]}
        report[f'uart_rx_irq_{side}'] = irq
        run['response']['uart_rx_irq_trace'] = deepcopy(irq)
    return measured, report, windows


def test_overlap_is_clipped_at_last_udr_read_and_not_called_parser_cost(tmp_path):
    measured, report, windows = _with_irq()
    result = write_rx_irq_window(measured, report, windows, tmp_path / 'irq.json')
    assert result['status'] == 'diagnostic_only'
    assert result['equivalence_proven'] is False
    assert (tmp_path / 'irq.json').is_file()
    for side in ('original', 'reconstructed'):
        first, second = result['sides'][side]
        assert first['rx_irq_overlap_ps'] == 2_000_000
        assert first['rx_irq_intervals_overlapping'] == 1
        assert first['remaining_ps_not_in_rx_irq'] == first['udr_to_tx_ps'] - 2_000_000
        assert second['rx_irq_overlap_ps'] == 0
    assert 'not timer ISR' in result['scope']


def test_complete_empty_rx_irq_trace_is_zero_but_not_other_irq_proof():
    measured, report, windows = _with_irq()
    for side, run in zip(('original', 'reconstructed'), report['runs']):
        irq = report[f'uart_rx_irq_{side}']
        irq.update(entry_count=0, exit_count=0, events=[])
        run['response']['uart_rx_irq_trace'] = deepcopy(irq)
    result = measure_rx_irq_window(measured, report, windows)
    assert result['status'] == 'diagnostic_only'
    assert all(row['rx_irq_overlap_ps'] == 0 for side in result['sides'].values() for row in side)
    assert 'not timer ISR' in result['scope']


@pytest.mark.parametrize('change', [
    lambda m,r,w: r['uart_rx_irq_original'].update(truncated=True),
    lambda m,r,w: r['uart_rx_irq_original']['events'].pop(),
    lambda m,r,w: r['uart_rx_irq_original']['events'][1].update(time_ps=1),
    lambda m,r,w: r['uart_rx_irq_original']['events'][0].update(event='exit'),
    lambda m,r,w: r['uart_rx_irq_original']['events'][0].update(name='TIMER0'),
    lambda m,r,w: r['uart_rx_irq_original'].update(entry_count=2),
    lambda m,r,w: r['uart_rx_irq_original']['events'][1].update(vector_word=7),
    lambda m,r,w: r.update(runner_binary_sha256='wrong'),
    lambda m,r,w: r['runs'][0]['response'].update(uart_rx_irq_trace={}),
])
def test_missing_mismatched_or_unpaired_irq_is_never_zero_duration(change):
    measured, report, windows = _with_irq()
    change(measured, report, windows)
    assert measure_rx_irq_window(measured, report, windows)['status'] == 'not_verified'
