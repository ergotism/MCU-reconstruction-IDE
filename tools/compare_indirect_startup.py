"""Compare attested pre-RXEN0 AVR indirect-address observations, not speed.

Call only after summarize_run attests the two isolated HEX/circuit/runner runs.
The first differing bounded sample is not a causal divergence or a full
execution-path match; code addresses across different HEX images are unrelated.
"""
from __future__ import annotations

import json
from pathlib import Path

from core.emulator.simulide_indirect_trace import validate_indirect_data_trace
from core.emulator.simulide_controller import SimulIDEError


def compare_indirect(measured: dict, report: dict) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        if (measured['status'] not in ('mismatch', 'observations_match') or
                measured['equivalence_proven'] is not False or
                measured['original_sha256'] == measured['candidate_sha256'] or
                measured['runner_sha256'] != report['runner_binary_sha256'] or
                measured['circuit_sha256'] != report['circuit_source_sha256'] or
                report['runner_capabilities'].get('indirect_data_pre_rxen_trace') is not True or
                report['equivalence_proven'] is not False):
            raise ValueError('Different attested HEX images and an indirect-capable runner required')
        traces = {}
        for side, measured_name, expected in (
            ('original', 'original', measured['original_sha256']),
            ('reconstructed', 'reconstructed', measured['candidate_sha256']),
        ):
            reply = report['runs'][0 if side == 'original' else 1]['response']
            trace = validate_indirect_data_trace(reply, measured['schedule']['duration_s'])
            first = next((event for event in reply['uart_rx_enable_trace']['events']
                          if event['module'].endswith('USART0') and event['enabled']), None)
            if (not trace['rxen0_seen'] or first is None or
                    first['time_ps'] != measured['sides'][measured_name]['rxen0_time_ps'] or
                    reply['firmware_sha256'] != expected or
                    trace != report[f'indirect_data_{side}'] or
                    any(e['time_ps'] > first['time_ps'] for e in trace['events'])):
                raise ValueError(f'{side}: indirect window not attested before first RXEN0')
            traces[side] = trace
        a, b = (traces[x]['events'] for x in ('original', 'reconstructed'))
        def identity(event: dict) -> tuple:
            return event['pointer'], event['access'], event['address']
        prefix = 0
        for left, right in zip(a, b):
            if identity(left) != identity(right):
                break
            prefix += 1
        first_difference = ({'sample_index': prefix, 'original': a[prefix], 'reconstructed': b[prefix]}
                            if prefix < min(len(a), len(b)) else None)
        result.update(status='diagnostic_only',
                      original_sha256=measured['original_sha256'],
                      candidate_sha256=measured['candidate_sha256'],
                      runner_sha256=measured['runner_sha256'],
                      circuit_sha256=measured['circuit_sha256'],
                      sides={side: {'count': t['count'], 'reads': t['reads'], 'writes': t['writes'],
                                    'regions': t['region_counts'], 'sample_count': len(t['events']),
                                    'events_truncated': t['events_truncated'],
                                    'top_pc_addresses': t['top_pc_addresses'][:8],
                                    'rxen0_time_ps': measured['sides'][side]['rxen0_time_ps']}
                             for side, t in traces.items()},
                      count_delta=traces['reconstructed']['count'] - traces['original']['count'],
                      bounded_matching_address_prefix=prefix,
                      first_different_bounded_sample=first_difference,
                      scope='Selected AVR X/Y/Z decoder accesses before first RXEN0 only. '
                            'PCs belong to separate compiled images. First sample difference is not '
                            'the first functional divergence; counts and event times are not '
                            'instruction-cycle costs or complete memory/heap/I/O coverage.')
    except (KeyError, TypeError, ValueError, IndexError, SimulIDEError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def write_comparison(measured: dict, report: dict, output: Path) -> dict:
    result = compare_indirect(measured, report)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    return result
