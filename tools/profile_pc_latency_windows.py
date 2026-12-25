"""Bounded per-image PC histograms between attested UART UDR and GPIO edges.

Window PCs belong to the firmware in that run only. Step totals are not elapsed
CPU time, parser cost, call coverage, or equivalence of the two firmwares.
"""
from __future__ import annotations

import json
from pathlib import Path

from core.emulator.simulide_automation import validate_pc_time_windows
from core.emulator.simulide_controller import SimulIDEError


def prepare_windows(scenario: dict, boundaries: dict) -> tuple[dict, list[dict]]:
    if (boundaries.get('status') != 'diagnostic_only' or
            boundaries.get('equivalence_proven') is not False):
        raise ValueError('Attested UART/GPIO boundaries required')
    inputs = scenario['serial']['inputs']
    if not 1 <= len(inputs) <= 4:
        raise ValueError('At most four selected terminal commands per pair')
    windows = []
    labels = []
    for side in ('original', 'reconstructed'):
        spans = boundaries['sides'][side]
        if len(spans) != len(inputs):
            raise ValueError('Missing per-command UART/GPIO boundaries')
        for index, span in enumerate(spans):
            start = round(span['last_hardware_udr_read_s'], 12)
            end = round(span['gpio_edge_s'], 12)
            if (not inputs[index]['time_s'] < start < end < scenario['duration_s'] or
                    index + 1 < len(inputs) and end >= inputs[index + 1]['time_s']):
                raise ValueError('UART/GPIO PC window crosses terminal-command boundary')
            windows.append({'start_s': start, 'end_s': end})
            labels.append({'firmware': side, 'command_index': index})
    replay = {**scenario, 'pc_time_windows': windows}
    replay.pop('watch_flash_byte_addresses', None)
    return replay, labels


def assess_window_replay(baseline: dict, replay: dict, labels: list[dict],
                         report: dict, original_sha: str, candidate_sha: str) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        if (baseline['status'] != 'diagnostic_only' or replay['status'] != 'diagnostic_only' or
                baseline['original_sha256'] != original_sha or replay['original_sha256'] != original_sha or
                baseline['candidate_sha256'] != candidate_sha or replay['candidate_sha256'] != candidate_sha or
                original_sha == candidate_sha):
            # Equal SHA between firmware images is refused, but both successive
            # runs of the same side must have the same SHA.
            raise ValueError('HEX identity differs across baseline and replay')
        request = report['scenario']['pc_time_windows']
        top_limit = report['scenario'].get('pc_time_top_limit', 128)
        if len(request) != len(labels) or len(request) > 8:
            raise ValueError('Missing bounded PC time windows')
        samples = {}
        for run_index, side in enumerate(('original', 'reconstructed')):
            response = report['runs'][run_index]['response']
            samples[side] = validate_pc_time_windows(response, request,
                                                     response['flash_size_words'],
                                                     top_limit=top_limit)['windows']
            if report['runs'][run_index]['request']['firmware_sha256'] != (
                    original_sha if side == 'original' else candidate_sha):
                raise ValueError('PC histogram firmware SHA does not match baseline')
        rows = []
        for window_index, label in enumerate(labels):
            side = label['firmware']
            command = label['command_index']
            before = baseline['sides'][side][command]
            after = replay['sides'][side][command]
            for field in ('last_decoded_s', 'last_hardware_udr_read_s', 'gpio_edge_s'):
                if abs(before[field] - after[field]) > .000000125:
                    raise ValueError('UART/GPIO anchor changed between baseline and PC replay')
            bounds = request[window_index]
            if (abs(bounds['start_s'] - before['last_hardware_udr_read_s']) > 1e-12 or
                    abs(bounds['end_s'] - before['gpio_edge_s']) > 1e-12):
                raise ValueError('PC window was not derived from baseline boundary')
            histogram = samples[side][window_index]
            rows.append({**label, 'start_s': bounds['start_s'], 'end_s': bounds['end_s'],
                         'total_steps': histogram['total_steps'],
                         'distinct_pcs': histogram['distinct_pcs'],
                         'other_steps': histogram['other_steps'],
                         'top_pcs': histogram['top_pcs']})
        result.update(status='diagnostic_only', original_sha256=original_sha,
                      candidate_sha256=candidate_sha, rows=rows,
                      scope='Per-firmware selected AVR PC steps between last hardware UDR read and GPIO edge. '
                            f'Histogram is top {top_limit} PCs plus residual, includes interrupts/background work; '
                            'step counts are not cycles or parser costs; no cross-HEX PC correspondence or equivalence.')
    except (KeyError, IndexError, TypeError, ValueError, SimulIDEError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def write_assessment(baseline: dict, replay: dict, labels: list[dict],
                     report: dict, original_sha: str, candidate_sha: str, output: Path) -> dict:
    result = assess_window_replay(baseline, replay, labels, report, original_sha, candidate_sha)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return result
