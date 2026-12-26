"""Attempt complete, bounded PC/cycle coverage in attested I6/G5 UART windows.

No source cost or firmware equivalence claim. A 16384-PC limit is per time
window; any nonzero residual is explicitly unclassified. Replay requires exact
Flash, terminal RX, TX anchors, and the previous top-2048 histogram prefix.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from core.emulator.simulide_automation import validate_pc_irq_partition, validate_uart_rx_trace
from tools.compare_simulide_pair import compare
from tools.measure_uart_response_window import response_window
from tools.summarize_simulide_baseline import summarize_run


def assess(previous: dict, full: dict, *, original_sha: str, candidate_sha: str) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        if (previous['status'] != 'diagnostic_only' or full['status'] != 'diagnostic_only' or
                previous['original_sha256'] != original_sha or
                previous['candidate_sha256'] != candidate_sha or
                full['original_sha256'] != original_sha or
                full['candidate_sha256'] != candidate_sha or original_sha == candidate_sha or
                len(previous['rows']) != 4 or len(full['rows']) != 4):
            raise ValueError('Top-2048 and full PC replay identities differ')
        rows = []
        for i, (a, b) in enumerate(zip(previous['rows'], full['rows'])):
            if (a['firmware'] != b['firmware'] or a['command_index'] != b['command_index'] or
                    any(a[k] != b[k] for k in ('start_s', 'end_s', 'total_steps', 'distinct_pcs',
                                              'total_scheduled_cycles')) or
                    a['top_pcs'] != b['top_pcs'][:len(a['top_pcs'])] or
                    a['top_pc_scheduled_cycles'] !=
                    b['top_pc_scheduled_cycles'][:len(a['top_pc_scheduled_cycles'])] or
                    b['other_steps'] > a['other_steps'] or
                    b['other_scheduled_cycles'] > a['other_scheduled_cycles'] or
                    sum(p['steps'] for p in b['top_pcs']) + b['other_steps'] != b['total_steps'] or
                    sum(b['top_pc_scheduled_cycles']) + b['other_scheduled_cycles'] !=
                    b['total_scheduled_cycles']):
                raise ValueError(f'Deep/full PC replay mismatch in window {i}')
            rows.append({'firmware': b['firmware'], 'command': b['command'],
                         'distinct_pcs': b['distinct_pcs'], 'total_steps': b['total_steps'],
                         'total_scheduled_cycles': b['total_scheduled_cycles'],
                         'top2048_other_steps': a['other_steps'],
                         'top2048_other_scheduled_cycles': a['other_scheduled_cycles'],
                         'top16384_other_steps': b['other_steps'],
                         'top16384_other_scheduled_cycles': b['other_scheduled_cycles']})
        result.update(status='diagnostic_only', original_sha256=original_sha,
                      candidate_sha256=candidate_sha, rows=rows,
                      candidate_pc_coverage_complete=all(r['top16384_other_steps'] == 0 and
                                                         r['top16384_other_scheduled_cycles'] == 0
                                                         for r in rows[2:]),
                      scope='Four selected own-HEX UDR-to-TX windows, 16384-PC limit each; '
                            'complete coverage only if candidate residual zero. Cycles are SR2 scheduled '
                            'cycles with IRQ entry potentially charged to preceding PC; '
                            'no exclusive function cost, physical calibration or I/O equivalence.')
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def run(root: Path) -> dict:
    base = root / 'uart-command-pc'
    previous = json.loads((base / 'deep/pc-windows.json').read_text())
    previous_plan = json.loads((base / 'deep/scenario.json').read_text())
    if (previous_plan.get('pc_time_top_limit') != 2048 or
            len(previous_plan.get('pc_time_windows', [])) != 4 or
            previous['status'] != 'diagnostic_only'):
        raise ValueError('Attested four-window top-2048 scenario required')
    out = base / 'full'
    out.mkdir(parents=True, exist_ok=True)
    plan = {**previous_plan, 'pc_time_top_limit': 16384, 'pc_time_irq_partition': True}
    scenario = out / 'scenario.json'
    scenario.write_text(json.dumps(plan, indent=2) + '\n')
    original, candidate = root / 'reference/convey15.hex', root / 'current-candidate/candidate.hex'
    runner = root / 'simulide-sr2/build-managed/executables/SimulIDE_1.1.0-SR2/simulide'
    circuit = root / 'pair-setup/circuit.sim1'
    manifest = compare(runner, circuit, 'mega2560-63', 'atmega2560', original,
                       candidate, scenario, out / 'pair', timeout_s=120)
    if manifest['status'] == 'not_verified':
        raise ValueError(f'Full PC replay unavailable: {manifest.get("error")}')
    measured = summarize_run(runner=runner, circuit=circuit, original=original,
                             candidate=candidate, scenario=scenario,
                             manifest=out / 'pair/comparison.json')
    report = json.loads(Path(manifest['report_path']).read_text())
    if (not report['serial_matched'] or report['scenario']['pc_time_windows'] != plan['pc_time_windows'] or
            report['scenario'].get('pc_time_top_limit') != 16384 or
            measured['original_sha256'] != previous['original_sha256'] or
            measured['candidate_sha256'] != previous['candidate_sha256'] or
            hashlib.sha256(original.read_bytes()).hexdigest() != previous['original_sha256'] or
            hashlib.sha256(candidate.read_bytes()).hexdigest() != previous['candidate_sha256']):
        raise ValueError('Full PC replay changed HEX/scenario/full UART')
    schedule = plan['serial']['inputs']
    if len(schedule) != 2:
        raise ValueError('Expected two ordered user terminal commands')
    rows = []
    for run_index, side in enumerate(('original', 'reconstructed')):
        response = report['runs'][run_index]['response']
        if report['runs'][run_index]['request']['firmware_sha256'] != (
                previous['original_sha256'] if run_index == 0 else previous['candidate_sha256']):
            raise ValueError('Replay request firmware SHA mismatch')
        samples = validate_pc_irq_partition(response, plan['pc_time_windows'],
                                            response['flash_size_words'], top_limit=16384)['windows']
        trace = validate_uart_rx_trace(response, plan['duration_s'])
        if trace != report[f'uart_rx_{side}'] or trace['truncated'] or trace['overrun_count']:
            raise ValueError('Full replay UART RX not attested')
        reads = [x for x in trace['events'] if x['module'].endswith('USART0Rx') and x['event'] == 'read']
        if bytes(x['byte'] for x in reads) != b''.join(cmd['text'].encode('ascii') for cmd in schedule):
            raise ValueError('Full replay UART RX sequence changed')
        raw = bytes.fromhex(report[f'serial_{side}_hex'])
        for command, fragment in enumerate((b'convey15 v2.4.0', b'G5: speed=1000')):
            old = previous['rows'][run_index * 2 + command]
            bounds = plan['pc_time_windows'][run_index * 2 + command]
            offset = sum(len(x['text'].encode('ascii')) for x in schedule[:command + 1])
            next_input = schedule[command + 1]['time_s'] if command + 1 < 2 else plan['duration_s']
            tx = response_window(raw, report[f'serial_{side}_time_ps'], fragment,
                                 round(schedule[command]['time_s'] * 1e12), round(next_input * 1e12))
            if (reads[offset - 1]['time_ps'] != round(bounds['start_s'] * 1e12) or
                    abs(tx['start_ps'] - round(bounds['end_s'] * 1e12)) > 125000):
                raise ValueError('Full replay moved selected UART anchor')
            rows.append({**{k: old[k] for k in ('firmware', 'command_index', 'command',
                                                 'start_s', 'end_s')}, **samples[run_index * 2 + command]})
    full = {'status': 'diagnostic_only', 'equivalence_proven': False,
            'original_sha256': measured['original_sha256'],
            'candidate_sha256': measured['candidate_sha256'], 'rows': rows}
    (out / 'pc-windows.json').write_text(json.dumps(full, indent=2) + '\n')
    summary = assess(previous, full, original_sha=measured['original_sha256'],
                     candidate_sha=measured['candidate_sha256'])
    if summary['status'] != 'diagnostic_only' or any('irq_partition' not in row for row in rows):
        raise ValueError('Full IRQ partition or prior PC replay identity NOT_VERIFIED')
    summary['irq_partition'] = [
        {'firmware': row['firmware'], 'command': row['command'],
         'total_steps': row['total_steps'], 'total_scheduled_cycles': row['total_scheduled_cycles'],
         **row['irq_partition']} for row in rows]
    (out / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    return summary


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP'])), ensure_ascii=False))
