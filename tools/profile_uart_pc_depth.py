"""Bounded depth extension for already-attested own-HEX UART PC windows.

This is coverage, NOT cycle attribution or dynamic call profiling. Require the
same Flash, identical selected anchors, PC prefix and whole-window step totals.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from core.emulator.simulide_automation import validate_pc_scheduled_cycles, validate_uart_rx_trace
from tools.attribute_pc_latency_windows import attribute_window_lines
from tools.compare_simulide_pair import compare
from tools.measure_uart_response_window import response_window
from tools.summarize_simulide_baseline import summarize_run


def assess(prior: dict, deep: dict, attribution: dict, *, original_sha: str,
           candidate_sha: str) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        if (prior['status'] != 'diagnostic_only' or deep['status'] != 'diagnostic_only' or
                attribution['status'] != 'diagnostic_only' or
                prior['original_sha256'] != deep['original_sha256'] or
                prior['candidate_sha256'] != deep['candidate_sha256'] or
                prior['original_sha256'] != original_sha or
                prior['candidate_sha256'] != candidate_sha or
                attribution['candidate_sha256'] != candidate_sha or
                original_sha == candidate_sha):
            raise ValueError('PC replay HEX identity or status changed')
        old, new = prior['rows'], deep['rows']
        mapped = attribution['windows']
        if (len(old) != 4 or len(new) != len(old) or len(mapped) != 2 or
                [r['firmware'] for r in new] != ['original'] * 2 + ['reconstructed'] * 2):
            raise ValueError('Expected exactly two commands per image and two candidate source rows')
        rows = []
        for index, (a, b) in enumerate(zip(old, new)):
            if (a['firmware'] != b['firmware'] or a['command_index'] != b['command_index'] or
                    a['start_s'] != b['start_s'] or a['end_s'] != b['end_s'] or
                    a['total_steps'] != b['total_steps'] or
                    a['top_pcs'] != b['top_pcs'][:len(a['top_pcs'])] or
                    b['other_steps'] > a['other_steps'] or
                    b['other_steps'] < 0 or b['distinct_pcs'] < len(b['top_pcs']) or
                    sum(p['steps'] for p in b['top_pcs']) + b['other_steps'] != b['total_steps'] or
                    len(b['top_pc_scheduled_cycles']) != len(b['top_pcs']) or
                    b['total_scheduled_cycles'] != (sum(b['top_pc_scheduled_cycles']) +
                                                    b['other_scheduled_cycles']) or
                    b['total_scheduled_cycles'] < b['total_steps'] or
                    b['other_scheduled_cycles'] < b['other_steps']):
                raise ValueError(f'PC top-128/deep replay mismatch in window {index}')
            row = {k: b[k] for k in ('firmware', 'command_index', 'command',
                                      'start_s', 'end_s', 'total_steps', 'distinct_pcs')}
            row.update(top128_other_steps=a['other_steps'],
                       top2048_other_steps=b['other_steps'],
                       total_scheduled_cycles=b['total_scheduled_cycles'],
                       top2048_ranked_scheduled_cycles=sum(b['top_pc_scheduled_cycles']),
                       other_scheduled_cycles=b['other_scheduled_cycles'])
            if index >= 2:
                assoc = mapped[index - 2]
                if (assoc['command_index'] != b['command_index'] or
                        assoc['total_steps'] != b['total_steps'] or
                        assoc['other_steps_not_in_ranked_list'] != b['other_steps']):
                    raise ValueError('Candidate source mapping disagrees with PC counters')
                cycle_assoc = assoc.get('scheduled_cycle_associations')
                if (not isinstance(cycle_assoc, dict) or
                        cycle_assoc['ranked_scheduled_cycles'] !=
                        row['top2048_ranked_scheduled_cycles'] or
                        cycle_assoc['mapped_cpp_scheduled_cycles'] >
                        cycle_assoc['ranked_scheduled_cycles']):
                    raise ValueError('Exact debug ELF scheduled-cycle association missing')
                row['mapped_cpp_ranked_steps'] = assoc['mapped_cpp_steps']
                row['mapped_cpp_scheduled_cycles'] = cycle_assoc['mapped_cpp_scheduled_cycles']
                row['top_cpp_scheduled_cycle_associations'] = cycle_assoc[
                    'top_cpp_scheduled_cycle_associations'][:8]
                row['top_cpp_lines'] = assoc['top_cpp_lines'][:8]
                row['rank_129_512'] = assoc.get('rank_129_512')
                row['rank_513_2048'] = assoc.get('rank_513_2048')
            rows.append(row)
        result.update(status='diagnostic_only', original_sha256=original_sha,
                      candidate_sha256=candidate_sha, rows=rows,
                      scope='Top-2048 PC step and scheduled AVR core-cycle coverage in same-HEX '
                            'I6/G5 UDR-to-TX replay. Cycles include interrupt entry charged to preceding PC; '
                            'residual unclassified; debug ELF Flash identical. Not exclusive source-line '
                            'cost, wall-clock time, dynamic function ownership, parser cost or equivalence.')
    except (KeyError, TypeError, ValueError, IndexError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def run(root: Path) -> dict:
    base = root / 'uart-command-pc'
    out = base / 'deep'
    out.mkdir(parents=True, exist_ok=True)
    prior = json.loads((base / 'pc-windows.json').read_text())
    source_scenario = base / 'scenario.json'
    source_scenario_sha256 = hashlib.sha256(source_scenario.read_bytes()).hexdigest()
    plan = json.loads(source_scenario.read_text())
    if (plan.get('pc_time_top_limit') is not None or len(plan['pc_time_windows']) != 4 or
            prior.get('status') != 'diagnostic_only' or
            plan['pc_time_windows'] != [{k: r[k] for k in ('start_s', 'end_s')} for r in prior['rows']]):
        raise ValueError('Missing original attested four-window top-128 scenario')
    plan['pc_time_top_limit'] = 2048
    scenario = out / 'scenario.json'
    scenario.write_text(json.dumps(plan, indent=2) + '\n')
    original, candidate = root / 'reference/convey15.hex', root / 'current-candidate/candidate.hex'
    runner = root / 'simulide-sr2/build-managed/executables/SimulIDE_1.1.0-SR2/simulide'
    circuit = root / 'pair-setup/circuit.sim1'
    manifest = compare(runner, circuit, 'mega2560-63', 'atmega2560', original, candidate,
                       scenario, out / 'pair', timeout_s=120)
    if manifest['status'] == 'not_verified':
        raise ValueError(f'Deep PC replay unavailable: {manifest.get("error")}')
    measured = summarize_run(runner=runner, circuit=circuit, original=original,
                             candidate=candidate, scenario=scenario,
                             manifest=out / 'pair/comparison.json')
    report = json.loads(Path(manifest['report_path']).read_text())
    if (not report['serial_matched'] or report['scenario']['pc_time_windows'] != plan['pc_time_windows'] or
            report['scenario'].get('pc_time_top_limit') != 2048 or
            measured['original_sha256'] != prior['original_sha256'] or
            measured['candidate_sha256'] != prior['candidate_sha256'] or
            hashlib.sha256(original.read_bytes()).hexdigest() != prior['original_sha256'] or
            hashlib.sha256(candidate.read_bytes()).hexdigest() != prior['candidate_sha256']):
        raise ValueError('Deep PC replay changed HEX/scenario/full UART')
    rows = []
    schedule = plan['serial']['inputs']
    fragments = (b'convey15 v2.4.0', b'G5: speed=1000')
    for run_index, side in enumerate(('original', 'reconstructed')):
        response = report['runs'][run_index]['response']
        if report['runs'][run_index]['request']['firmware_sha256'] != (
                prior['original_sha256'] if run_index == 0 else prior['candidate_sha256']):
            raise ValueError('Replay request firmware SHA mismatch')
        samples = validate_pc_scheduled_cycles(response, plan['pc_time_windows'],
                                           response['flash_size_words'], top_limit=2048)['windows']
        trace = validate_uart_rx_trace(response, plan['duration_s'])
        if trace != report[f'uart_rx_{side}'] or trace['truncated'] or trace['overrun_count']:
            raise ValueError('Deep replay UART RX not attested')
        reads = [x for x in trace['events'] if x['module'].endswith('USART0Rx') and x['event'] == 'read']
        if bytes(x['byte'] for x in reads) != b''.join(cmd['text'].encode('ascii') for cmd in schedule):
            raise ValueError('Deep replay UART RX sequence changed')
        raw = bytes.fromhex(report[f'serial_{side}_hex'])
        for command in range(2):
            old = prior['rows'][run_index * 2 + command]
            next_input = schedule[command + 1]['time_s'] if command + 1 < 2 else plan['duration_s']
            bounds = plan['pc_time_windows'][run_index * 2 + command]
            offset = sum(len(x['text'].encode('ascii')) for x in schedule[:command + 1])
            tx = response_window(raw, report[f'serial_{side}_time_ps'], fragments[command],
                                 round(schedule[command]['time_s'] * 1e12), round(next_input * 1e12))
            if (reads[offset - 1]['time_ps'] != round(bounds['start_s'] * 1e12) or
                    abs(tx['start_ps'] - round(bounds['end_s'] * 1e12)) > 125000):
                raise ValueError('Deep PC replay moved selected UART anchor')
            rows.append({**{k: old[k] for k in ('firmware', 'command_index', 'command',
                                                  'start_s', 'end_s')}, **samples[run_index * 2 + command]})
    deep = {'status': 'diagnostic_only', 'equivalence_proven': False,
            'original_sha256': measured['original_sha256'],
            'candidate_sha256': measured['candidate_sha256'], 'rows': rows}
    (out / 'pc-windows.json').write_text(json.dumps(deep, indent=2) + '\n')
    mapped = attribute_window_lines(candidate, root / 'current-candidate/generated.cpp',
                                    deep, out / 'source')
    summary = assess(prior, deep, mapped,
                     original_sha=measured['original_sha256'],
                     candidate_sha=measured['candidate_sha256'])
    if summary['status'] == 'diagnostic_only':
        summary['base_scenario_sha256'] = source_scenario_sha256
        summary['selected_serial_inputs'] = [
            {'time_s': item['time_s'], 'text': item['text']} for item in schedule]
    (out / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    return summary


if __name__ == '__main__':
    import os
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP'])), ensure_ascii=False))
