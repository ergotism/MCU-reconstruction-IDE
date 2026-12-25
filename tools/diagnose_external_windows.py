"""Classify attested digital observations by time window, without an equivalence PASS.

Window comparison deliberately does not realign edges or infer causality. A
count mismatch cannot tell which physical transition was lost; time shift
means only that equally ordered *captured* levels have different timestamps.
"""
from __future__ import annotations

import json
import math
from pathlib import Path

from core.emulator.simulide_vcd import read_vcd, VcdError


class WindowDiagnosticError(ValueError):
    pass


def _finite(value: object) -> bool:
    return type(value) in (float, int) and math.isfinite(value)


def _capture(run: dict, report: dict, side: str, duration: float) -> dict:
    try:
        path = Path(run['request']['output_vcd'])
        capture = read_vcd(path)
        response = run['response']
        if (capture != report[side] or
                capture['sha256'] != response['vcd_sha256'] or
                run['request']['firmware_sha256'] != response['firmware_sha256']):
            raise WindowDiagnosticError(f'{side}: VCD/firmware identity differs from the selected run')
        # read_vcd normalizes timestamps to each signal's first sample. A late
        # first sample would make absolute RXEN0/input windows meaningless.
        for signal in capture['signals'].values():
            if abs(signal['duration_s'] - duration) > max(1e-9, duration * 1e-6):
                raise WindowDiagnosticError(f'{side}: VCD capture does not start at scenario zero')
        return capture
    except (OSError, VcdError) as exc:
        raise WindowDiagnosticError(f'{side}: cannot verify selected VCD: {exc}') from exc


def _classify(left: dict, right: dict, start: float, end: float, tolerance: float) -> dict:
    a = [(t, v) for t, v in left['edges'] if start <= t < end]
    b = [(t, v) for t, v in right['edges'] if start <= t < end]
    result = {'original_edges': len(a), 'reconstructed_edges': len(b),
              'original_first_edge_s': a[0][0] if a else None,
              'reconstructed_first_edge_s': b[0][0] if b else None}
    if not a and not b:
        result['classification'] = 'no_observed_edges'
    elif len(a) != len(b):
        result['classification'] = 'edge_count_differs_unpaired'
    elif [v for _, v in a] != [v for _, v in b]:
        result['classification'] = 'level_sequence_differs_unpaired'
    else:
        deltas = [tb - ta for (ta, _), (tb, _) in zip(a, b)]
        result['classification'] = ('same_ordered_levels_within_tolerance'
                                    if all(abs(d) <= tolerance for d in deltas)
                                    else 'same_ordered_levels_timing_shift')
        result['first_paired_delta_s'] = deltas[0]
        result['max_abs_paired_delta_s'] = max(map(abs, deltas))
    return result


def diagnose(measured: dict, report: dict) -> dict:
    """Requires a *fresh* summarize_run result for this report and local VCDs."""
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        if (measured['status'] not in ('mismatch', 'observations_match') or
                measured['equivalence_proven'] is not False or
                report['equivalence_proven'] is not False or
                measured['runner_sha256'] != report['runner_binary_sha256'] or
                measured['circuit_sha256'] != report['circuit_source_sha256'] or
                measured['original_sha256'] == measured['candidate_sha256'] or
                measured['mismatch_count'] != report['mismatch_count'] or
                measured['schedule']['channels'] != report['signal_map'] or
                measured['schedule'] != {k: report['scenario'].get(k) for k in
                                         ('duration_s', 'tolerance_s', 'channels', 'inputs', 'serial')}):
            raise WindowDiagnosticError('Selected two-HEX report and attested schedule disagree')
        plan = measured['schedule']
        duration, tolerance = plan['duration_s'], plan['tolerance_s']
        if (not _finite(duration) or not 0 < duration <= 60 or
                not _finite(tolerance) or not 0 <= tolerance <= 60 or
                not isinstance(report['runs'], list) or len(report['runs']) != 2 or
                not plan.get('serial') or not plan['serial'].get('inputs')):
            raise WindowDiagnosticError('Finite duration, tolerance and terminal inputs required')
        first_input = plan['serial']['inputs'][0]['time_s']
        if not _finite(first_input) or not 0 <= first_input < duration:
            raise WindowDiagnosticError('First terminal input outside scenario')
        captures = {}
        rxen = {}
        for side, expected, run in zip(('original', 'reconstructed'),
                                       (measured['original_sha256'], measured['candidate_sha256']),
                                       report['runs']):
            if (run['request']['firmware_sha256'] != expected or
                    run['response']['firmware_sha256'] != expected):
                raise WindowDiagnosticError(f'{side}: HEX identity differs')
            captures[side] = _capture(run, report, side, duration)
            rxen[side] = measured['sides'][side]['rxen0_time_ps'] * 1e-12
            if not _finite(rxen[side]) or not 0 <= rxen[side] < first_input:
                raise WindowDiagnosticError(f'{side}: RXEN0 not before selected input')
        boundaries = (0., min(rxen.values()), max(rxen.values()), first_input, duration)
        if list(boundaries) != sorted(boundaries):
            raise WindowDiagnosticError('Window ordering inconsistent')
        windows = (('before_either_rxen0', boundaries[0], boundaries[1]),
                   ('readiness_gap', boundaries[1], boundaries[2]),
                   ('both_ready_before_input', boundaries[2], boundaries[3]),
                   ('after_first_terminal_input', boundaries[3], boundaries[4]))
        channels = {}
        for original, reconstructed in plan['channels'].items():
            a = captures['original']['signals'][original]
            b = captures['reconstructed']['signals'][reconstructed]
            if (a['unknown'] or b['unknown'] or
                    a['initial_level'] is None or b['initial_level'] is None):
                raise WindowDiagnosticError(f'{original}: unknown digital level in VCD')
            channels[original] = {
                'reconstructed_signal': reconstructed,
                'initial_levels': {'original': a['initial_level'], 'reconstructed': b['initial_level']},
                'initial_level_differs': a['initial_level'] != b['initial_level'],
                'windows': {label: {'start_s': start, 'end_s': end,
                                    **_classify(a, b, start, end, tolerance)}
                            for label, start, end in windows},
            }
        result.update(status='diagnostic_only',
                      original_sha256=measured['original_sha256'],
                      candidate_sha256=measured['candidate_sha256'],
                      runner_sha256=measured['runner_sha256'],
                      circuit_sha256=measured['circuit_sha256'],
                      vcd_sha256={side: captures[side]['sha256'] for side in captures},
                      first_rxen0_s=rxen,
                      first_terminal_input_s=first_input,
                      channels=channels,
                      scope='Only scenario-mapped digital signals, absolute simulation windows and '
                            'first terminal input. No temporal realignment or inferred causal edge '
                            'matching. A window with no edges is not a PASS. Capture lacks other '
                            'outputs unless separately selected in the scenario.')
    except (KeyError, TypeError, IndexError, ValueError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def write_diagnostic(measured: dict, report: dict, path: Path) -> dict:
    result = diagnose(measured, report)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return result
