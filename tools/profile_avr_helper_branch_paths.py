"""Replay selected exact-Flash BRxx PCs with bounded taken/fallthrough counts.

Same candidate HEX twice; require complete previous PC/IRQ histograms, exact
serial timestamps and selected VCD signals against earlier candidate replay.
This identifies branch decisions, not input region, cause or source cost.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from core.emulator.simulide_automation import SimulIDEAutomation, validate_pc_branch_watch
from tools.select_avr_helper_branches import run as select_branches


def run(root: Path) -> dict:
    base = root / 'uart-command-pc/full'
    selection = select_branches(root)
    if selection['status'] != 'diagnostic_only':
        raise ValueError('Exact helper branch selection NOT_VERIFIED: ' + str(selection.get('reason')))
    candidate = root / 'current-candidate/candidate.hex'
    old_plan = json.loads((base / 'scenario.json').read_text())
    if (old_plan.get('pc_time_top_limit') != 16384 or
            old_plan.get('pc_time_irq_partition') is not True or
            len(old_plan.get('pc_time_windows', [])) != 4 or
            hashlib.sha256(candidate.read_bytes()).hexdigest() != selection['candidate_sha256']):
        raise ValueError('Full original PC replay scenario or candidate HEX unavailable')
    old_manifest = json.loads((base / 'pair/comparison.json').read_text())
    previous = json.loads(Path(old_manifest['report_path']).read_text())
    old_candidate = previous['runs'][1]['response']['bounded_pc_time_windows']
    if (old_candidate['requested'] != old_plan['pc_time_windows'] or
            len(old_candidate['windows']) != 4 or
            any(row['other_steps'] or row['other_scheduled_cycles']
                for row in old_candidate['windows'])):
        raise ValueError('Earlier candidate PC/cycle replay incomplete')
    out = base / 'branch-replay'
    out.mkdir(parents=True, exist_ok=True)
    plan = {**old_plan, 'pc_time_branch_words': selection['pc_time_branch_words']}
    (out / 'scenario.json').write_text(json.dumps(plan, indent=2) + '\n')
    runner = root / 'simulide-sr2/build-managed/executables/SimulIDE_1.1.0-SR2/simulide'
    circuit = root / 'pair-setup/circuit.sim1'
    outcome = SimulIDEAutomation(runner, timeout_s=120).verify(
        circuit, 'mega2560-63', 'atmega2560', candidate, candidate, plan,
        out / 'same-hex')
    report = outcome['report']
    if (report['runner_binary_sha256'] != previous['runner_binary_sha256'] or
            report['circuit_source_sha256'] != previous['circuit_source_sha256'] or
            not report['matched_observations'] or not report['serial_matched'] or
            report.get('serial_timestamps_available') is not True or
            any(row['request']['firmware_sha256'] != selection['candidate_sha256']
                for row in report['runs'])):
        raise ValueError('Branch replay runner/HEX/circuit/I/O identity changed')
    for side in ('original', 'reconstructed'):
        if (report[f'serial_{side}_hex'] != previous['serial_reconstructed_hex'] or
                report[f'serial_{side}_time_ps'] != previous['serial_reconstructed_time_ps'] or
                report[side]['signals'] != previous['reconstructed']['signals']):
            raise ValueError('Branch replay moved candidate UART/VCD anchors')
    counters = []
    for run_row in report['runs']:
        raw = run_row['response']
        windows = validate_pc_branch_watch(raw, plan['pc_time_windows'],
                                           raw['flash_size_words'],
                                           selection['pc_time_branch_words'], top_limit=16384)['windows']
        for old, new in zip(old_candidate['windows'], windows):
            comparable = {key: value for key, value in new.items() if key != 'branch_watch'}
            # Qt QHash iteration order of named ISR buckets is not stable
            # between fresh runner processes. Their validated totals are.
            for value in (old, comparable):
                value['irq_partition']['irq_interior'].sort(key=lambda entry: entry['name'])
            if comparable != old:
                changed = [key for key in sorted(set(old) | set(comparable))
                           if old.get(key) != comparable.get(key)]
                raise ValueError('Branch replay changed attested PC/IRQ budget fields: '
                                 + str(changed[:12]))
        counters.append([[x for x in row['branch_watch']] for row in windows])
    if counters[0] != counters[1]:
        raise ValueError('Same-HEX BRxx outcomes not repeatable')
    rows = []
    for index in (2, 3):
        observations = counters[0][index]
        grouped = {}
        records = []
        for selected, decision in zip(selection['branches'], observations):
            if (decision['pc_word'] != selected['pc_word'] or
                    decision['opcode_word'] != selected['opcode_word']):
                raise ValueError('Selected helper branch opcode changed')
            group = grouped.setdefault(selected['helper'], {'taken': 0, 'fallthrough': 0,
                                                              'selected_pcs': 0})
            group['taken'] += decision['taken']
            group['fallthrough'] += decision['fallthrough']
            group['selected_pcs'] += 1
            records.append({**selected, 'taken': decision['taken'],
                            'fallthrough': decision['fallthrough']})
        rows.append({'command_index': index - 2, 'command': ('I6', 'G5 S1000')[index - 2],
                     'total_steps': old_candidate['windows'][index]['total_steps'],
                     'total_scheduled_cycles': old_candidate['windows'][index]['total_scheduled_cycles'],
                     'helper_brxx': grouped, 'branch_decisions': records,
                     'top_observed_brxx': sorted(records,
                        key=lambda x: (-(x['taken'] + x['fallthrough']), x['pc_word']))[:8]})
    result = {'status': 'diagnostic_only', 'equivalence_proven': False,
              'candidate_sha256': selection['candidate_sha256'],
              'same_hex_exact_repeat': True, 'rows': rows,
              'scope': 'Selected executed BRBS/BRBC in exact-Flash mem_read/write symbol ranges '
                       'only; taken/fallthrough before IRQ dispatch. Other branch/skip forms, '
                       'virtual data-address classes, function cost and I/O equivalence unproven.'}
    (out / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP'])), ensure_ascii=False))
