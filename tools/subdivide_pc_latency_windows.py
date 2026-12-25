"""Diagnostic-only subdivision of attested, own-image UDR-to-output PC windows.

A 128-PC histogram can hide substantial execution in its residual. Split each
candidate window into four non-overlapping simulated-time slices using its
already attested UDR/output boundaries. This does not change the runner hook,
identify execution paths, or equate PCs across independently compiled HEXes.
"""
from __future__ import annotations

import json
from pathlib import Path

from core.emulator.simulide_automation import validate_pc_time_windows
from core.emulator.simulide_controller import SimulIDEError


def prepare_slices(scenario: dict, boundaries: dict, whole: dict,
                   *, parts: int = 4) -> tuple[dict, list[dict]]:
    if (type(parts) is not int or parts != 4 or
            boundaries.get('status') != 'diagnostic_only' or
            whole.get('status') != 'diagnostic_only' or
            boundaries.get('equivalence_proven') is not False or
            whole.get('equivalence_proven') is not False or
            boundaries.get('candidate_sha256') != whole.get('candidate_sha256') or
            boundaries.get('original_sha256') != whole.get('original_sha256')):
        raise ValueError('Exactly four slices require same attested candidate HEX and boundaries')
    inputs = scenario['serial']['inputs']
    spans = boundaries['sides']['reconstructed']
    rows = [row for row in whole['rows'] if row['firmware'] == 'reconstructed']
    if not 1 <= len(inputs) <= 2 or len(spans) != len(inputs) or len(rows) != len(inputs):
        raise ValueError('One or two complete reconstructed command windows required')
    windows, labels = [], []
    for index, (command, span, row) in enumerate(zip(inputs, spans, rows)):
        start = round(span['last_hardware_udr_read_s'] * 1e12)
        end = round(span['gpio_edge_s'] * 1e12)
        next_input = (inputs[index + 1]['time_s'] if index + 1 < len(inputs)
                      else scenario['duration_s'])
        if (row['command_index'] != index or row['total_steps'] < parts or
                not round(command['time_s'] * 1e12) < start < end < round(next_input * 1e12) or
                end - start < parts or
                abs(row['start_s'] - start * 1e-12) > 1e-12 or
                abs(row['end_s'] - end * 1e-12) > 1e-12):
            raise ValueError('Whole PC histogram is not bound to selected UART/output interval')
        cuts = [start + (end - start) * part // parts for part in range(parts + 1)]
        if len(set(cuts)) != parts + 1:
            raise ValueError('Slices collapse at picosecond resolution')
        for part, (a, b) in enumerate(zip(cuts, cuts[1:])):
            windows.append({'start_s': round(a * 1e-12, 12),
                            'end_s': round(b * 1e-12, 12)})
            labels.append({'firmware': 'reconstructed', 'command_index': index,
                           'slice_index': part, 'start_ps': a, 'end_ps': b})
    replay = dict(scenario)
    replay.pop('watch_flash_byte_addresses', None)
    replay['pc_time_windows'] = windows
    return replay, labels


def assess_slices(whole: dict, boundaries: dict, replay_boundaries: dict,
                  labels: list[dict], report: dict) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        if (whole['status'] != 'diagnostic_only' or
                boundaries['status'] != 'diagnostic_only' or
                replay_boundaries['status'] != 'diagnostic_only' or
                any(item['candidate_sha256'] != whole['candidate_sha256'] or
                    item['original_sha256'] != whole['original_sha256']
                    for item in (boundaries, replay_boundaries))):
            raise ValueError('Baseline, replay and whole PC window HEX identities differ')
        request = report['scenario']['pc_time_windows']
        if len(labels) != len(request) or len(request) not in (4, 8):
            raise ValueError('Missing bounded four-part candidate PC windows')
        reply = report['runs'][1]['response']
        if report['runs'][1]['request']['firmware_sha256'] != whole['candidate_sha256']:
            raise ValueError('PC histogram was not captured from baseline candidate HEX')
        samples = validate_pc_time_windows(reply, request, reply['flash_size_words'])['windows']
        rows = []
        for i, (label, interval, sample) in enumerate(zip(labels, request, samples)):
            command = label['command_index']
            original_span = boundaries['sides']['reconstructed'][command]
            replay_span = replay_boundaries['sides']['reconstructed'][command]
            if (label['firmware'] != 'reconstructed' or label['slice_index'] != i % 4 or
                    command != i // 4 or
                    abs(interval['start_s'] - label['start_ps'] * 1e-12) > 1e-12 or
                    abs(interval['end_s'] - label['end_ps'] * 1e-12) > 1e-12):
                raise ValueError('Slice and request boundaries disagree')
            for key in ('last_decoded_s', 'last_hardware_udr_read_s', 'gpio_edge_s'):
                if abs(original_span[key] - replay_span[key]) > .000000125:
                    raise ValueError('UART/GPIO anchor moved between baseline and replay')
            rows.append({'firmware': 'reconstructed', 'command_index': command,
                         'slice_index': label['slice_index'],
                         'start_s': interval['start_s'], 'end_s': interval['end_s'],
                         'total_steps': sample['total_steps'],
                         'distinct_pcs': sample['distinct_pcs'],
                         'other_steps': sample['other_steps'],
                         'top_pcs': sample['top_pcs']})
        whole_rows = [item for item in whole['rows'] if item['firmware'] == 'reconstructed']
        summaries = []
        for command, baseline in enumerate(whole_rows):
            sliced = rows[command * 4:(command + 1) * 4]
            if len(sliced) != 4 or any(a['end_s'] != b['start_s'] for a, b in zip(sliced, sliced[1:])):
                raise ValueError('Sliced candidate time coverage has a gap')
            steps = sum(item['total_steps'] for item in sliced)
            # A PC replay can shift an attested edge by at most 125 ns. This
            # finite step difference is retained, never silently normalized.
            if abs(steps - baseline['total_steps']) > 256:
                raise ValueError('Split replay changed the whole-window step total')
            summaries.append({'command_index': command,
                              'whole_steps': baseline['total_steps'],
                              'sliced_steps': steps,
                              'whole_other_steps': baseline['other_steps'],
                              'sliced_other_steps': sum(item['other_steps'] for item in sliced),
                              'sliced_top128_ranked_steps': steps - sum(item['other_steps'] for item in sliced)})
        result.update(status='diagnostic_only', original_sha256=whole['original_sha256'],
                      candidate_sha256=whole['candidate_sha256'], rows=rows,
                      summaries=summaries,
                      scope='Only four disjoint candidate-HEX PC time slices per attested UDR/GPIO window; '
                            'top 128 PCs per slice, residual remains; no line cost, call stack, cross-HEX '
                            'PC identity, causality or equivalence.')
    except (KeyError, IndexError, TypeError, ValueError, SimulIDEError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def write_assessment(whole: dict, boundaries: dict, replay_boundaries: dict,
                     labels: list[dict], report: dict, output: Path) -> dict:
    result = assess_slices(whole, boundaries, replay_boundaries, labels, report)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + '\n')
    return result
