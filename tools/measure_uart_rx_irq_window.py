"""Bound selected UDR-read -> first TX-write overlap with observed RX ISR intervals.

Only USART RX interrupt boundaries are observable here. Even complete zero
RX-ISR overlap does not exclude timer interrupts, software parser work, or
virtual stack overhead; sums are not causal attribution.
"""
from __future__ import annotations

import json
from pathlib import Path

from tools.segment_uart_tx_path import segment_uart_path


def measure_rx_irq_window(measured: dict, report: dict, windows: dict) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    path = segment_uart_path(measured, report, windows)
    if path['status'] != 'diagnostic_only':
        result['reason'] = 'Full UART path not attested'
        return result
    try:
        sides = {}
        for side, run in zip(('original', 'reconstructed'), report['runs']):
            irq = report[f'uart_rx_irq_{side}']
            if (run['response']['uart_rx_irq_trace'] != irq or irq['truncated'] or
                    type(irq['entry_count']) is not int or type(irq['exit_count']) is not int or
                    irq['entry_count'] != irq['exit_count'] or
                    irq['entry_count'] != len(irq['events']) // 2 or
                    len(irq['events']) != 2 * irq['entry_count']):
                raise ValueError(f'{side}: RX IRQ trace incomplete or not attested')
            intervals = []
            for entry, exit in zip(irq['events'][::2], irq['events'][1::2]):
                if (entry['event'] != 'entry' or exit['event'] != 'exit' or
                        entry['name'] != exit['name'] or
                        entry['vector_word'] != exit['vector_word'] or
                        not entry['name'].endswith(('USART0_R', 'USART_R')) or
                        type(entry['time_ps']) is not int or type(exit['time_ps']) is not int or
                        not 0 <= entry['time_ps'] <= exit['time_ps'] or
                        intervals and entry['time_ps'] < intervals[-1][1]):
                    raise ValueError(f'{side}: unpaired, overlapping or reordered RX ISR')
                intervals.append((entry['time_ps'], exit['time_ps']))
            rows = []
            for boundary in path['sides'][side]:
                begin, end = boundary['last_udr_read_ps'], boundary['first_fragment_tx_write_ps']
                if type(begin) is not int or type(end) is not int or begin > end:
                    raise ValueError(f'{side}: invalid attested UART boundary')
                overlap = sum(max(0, min(end, stop) - max(begin, start))
                              for start, stop in intervals)
                rows.append({'command_index': boundary['command_index'],
                             'udr_to_tx_ps': end - begin,
                             'rx_irq_overlap_ps': overlap,
                             'rx_irq_intervals_overlapping': sum(start < end and stop > begin
                                                                for start, stop in intervals),
                             'remaining_ps_not_in_rx_irq': end - begin - overlap})
            sides[side] = rows
        result.update(status='diagnostic_only', original_sha256=path['original_sha256'],
                      candidate_sha256=path['candidate_sha256'], runner_sha256=path['runner_sha256'],
                      circuit_sha256=path['circuit_sha256'], sides=sides,
                      scope='Selected complete USART RX ISR entry/exit overlap only; not timer ISR, '
                            'parser duration, software ring buffer, cost or causal attribution')
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def write_rx_irq_window(measured: dict, report: dict, windows: dict, path: Path) -> dict:
    result = measure_rx_irq_window(measured, report, windows)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return result
