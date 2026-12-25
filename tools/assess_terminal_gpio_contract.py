"""Selected terminal-command/digital-output contract; never whole-firmware PASS.

All signals and expected transitions come from the caller's explicit scenario.
A source-specific command/pin mapping belongs in the fixture, not this tool.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path

from tools.diagnose_external_windows import diagnose


def _observations(signal: dict, start: float, end: float, before: int,
                  after: int, max_latency_s: float) -> dict:
    edges = signal['edges']
    initial = signal['initial_level']
    level = next((v for t, v in reversed(edges) if t < start), initial)
    window = [(t, v) for t, v in edges if start <= t < end]
    return {'observed': level == before and len(window) == 1 and
            window[0][1] == after and window[0][0] - start <= max_latency_s,
            'level_before_input': level, 'edges_in_window': len(window),
            'first_edge_s': window[0][0] if window else None,
            'first_level': window[0][1] if window else None}


def assess(measured: dict, report: dict, *, signal: str, transitions: list[dict],
           max_latency_s: float) -> dict:
    """Require consecutive input-index transitions with explicit before/after.

    A transition occupies [input time, next input time), or up to scenario end.
    An output with extra edges, wrong initial level or late response is a
    contract violation, not a parser diagnosis. No claim about other outputs.
    """
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        proven = diagnose(measured, report)
        if proven['status'] != 'diagnostic_only':
            raise ValueError(f'Attestation: {proven.get("reason")}')
        inputs = measured['schedule']['serial']['inputs']
        duration = measured['schedule']['duration_s']
        if (signal not in proven['channels'] or not transitions or
                type(max_latency_s) not in (float, int) or
                not math.isfinite(max_latency_s) or max_latency_s <= 0 or
                len(transitions) != len(inputs)):
            raise ValueError('Explicit selected signal, transition for every input and finite latency required')
        for index, transition in enumerate(transitions):
            if (type(transition) is not dict or set(transition) !=
                    {'input_index', 'before', 'after', 'uart_response'} or
                    transition['input_index'] != index or
                    type(transition['before']) is not int or
                    type(transition['after']) is not int or
                    transition['before'] not in (0, 1) or transition['after'] not in (0, 1) or
                    transition['before'] == transition['after'] or
                    not isinstance(transition['uart_response'], str) or
                    not transition['uart_response'].isascii() or not transition['uart_response']):
                raise ValueError('Each input needs a distinct digital transition and UART response')
        chosen = {'original': signal,
                  'reconstructed': proven['channels'][signal]['reconstructed_signal']}
        sides = {}
        for side in ('original', 'reconstructed'):
            if measured['sides'][side]['input_at_decoder'] is not True:
                raise ValueError(f'{side}: terminal bytes not confirmed at MCU decoder')
            capture = report[side]['signals'][chosen[side]]
            data = bytes.fromhex(report[f'serial_{side}_hex'])
            timestamps = report[f'serial_{side}_time_ps']
            reply = report['runs'][0 if side == 'original' else 1]['response']
            packed = bytes.fromhex(reply['serial_tx_time_ps_le64_hex'])
            decoded = [int.from_bytes(packed[i:i + 8], 'little')
                       for i in range(0, len(packed), 8)]
            if (len(packed) != 8 * len(data) or decoded != timestamps or
                    data.hex() != reply['serial_tx_hex'] or
                    hashlib.sha256(data).hexdigest() != measured['sides'][side]['decoded_tx_sha256'] or
                    any(type(t) is not int or t < 0 for t in timestamps)):
                raise ValueError(f'{side}: missing decoded UART timing attestation')
            entries = []
            for index, transition in enumerate(transitions):
                start = inputs[index]['time_s']
                end = inputs[index + 1]['time_s'] if index + 1 < len(inputs) else duration
                if end - start <= max_latency_s:
                    raise ValueError('Command windows must exceed selected output latency bound')
                edge = _observations(capture, start, end, transition['before'],
                                     transition['after'], max_latency_s)
                fragment = transition['uart_response'].encode('ascii')
                found = next((i for i in range(len(data) - len(fragment) + 1)
                              if data[i:i + len(fragment)] == fragment and
                              start < timestamps[i] * 1e-12 and
                              timestamps[i + len(fragment) - 1] * 1e-12 < end), None)
                entries.append({**edge, 'uart_response_observed': found is not None,
                                'response_end_s': (timestamps[found + len(fragment) - 1] * 1e-12
                                                   if found is not None else None)})
            sides[side] = {'observed': all(x['observed'] and x['uart_response_observed'] for x in entries),
                           'transitions': entries}
        tolerance = measured['schedule']['tolerance_s']
        paired = all(left['observed'] and right['observed'] and
                     abs(left['first_edge_s'] - right['first_edge_s']) <= tolerance
                     for left, right in zip(sides['original']['transitions'],
                                            sides['reconstructed']['transitions']))
        result.update(status='diagnostic_only', original_sha256=proven['original_sha256'],
                      candidate_sha256=proven['candidate_sha256'],
                      circuit_sha256=proven['circuit_sha256'],
                      vcd_sha256=proven['vcd_sha256'],
                      signal=signal, transitions=transitions, max_latency_s=max_latency_s,
                      tolerance_s=tolerance, sides=sides,
                      selected_output_edge_times_within_tolerance=paired,
                      scope='Only named GPIO and UART response fragments for explicit terminal commands. '
                            'Selected transitions and latency, not all actuator outputs, firmware '
                            'equivalence, or a claim about what caused any violation.')
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def write_assessment(measured: dict, report: dict, path: Path, **kwargs) -> dict:
    result = assess(measured, report, **kwargs)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return result
