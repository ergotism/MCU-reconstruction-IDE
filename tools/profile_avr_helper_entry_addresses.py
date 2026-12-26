"""Same-HEX AVR-GCC r25:r24 entry-address observation in post-ready UART windows.

Requires independently attested ABI fixture before interpreting bins; result is
NOT_VERIFIED if the fixture has not been supplied. No virtual address class is
inferred from branch decisions, and no helper cycle attribution is claimed.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from core.emulator.simulide_automation import SimulIDEAutomation, validate_pc_entry_address_probes
from tools.select_avr_entry_address_probes import run as select_probes


def run(root: Path) -> dict:
    base = root / 'uart-command-pc/full'
    selection = select_probes(root)
    if selection['status'] != 'diagnostic_only':
        raise ValueError('Exact ABI entry selection NOT_VERIFIED: ' + str(selection.get('reason')))
    candidate = root / 'current-candidate/candidate.hex'
    plan = json.loads((base / 'scenario.json').read_text())
    if (plan.get('pc_time_top_limit') != 16384 or
            plan.get('pc_time_irq_partition') is not True or
            len(plan.get('pc_time_windows', [])) != 4 or
            hashlib.sha256(candidate.read_bytes()).hexdigest() != selection['candidate_sha256']):
        raise ValueError('Full PC/IRQ windows or exact candidate HEX unavailable')
    old_manifest = json.loads((base / 'pair/comparison.json').read_text())
    previous = json.loads(Path(old_manifest['report_path']).read_text())
    old_candidate = previous['runs'][1]['response']['bounded_pc_time_windows']
    if (old_candidate['requested'] != plan['pc_time_windows'] or
            any(row['other_steps'] or row['other_scheduled_cycles'] for row in old_candidate['windows'])):
        raise ValueError('Earlier PC/IRQ replay incomplete')
    out = base / 'entry-address-replay'
    out.mkdir(parents=True, exist_ok=True)
    plan['pc_entry_address_probes'] = selection['pc_entry_address_probes']
    (out / 'scenario.json').write_text(json.dumps(plan, indent=2) + '\n')
    result = SimulIDEAutomation(
        root / 'simulide-sr2/build-managed/executables/SimulIDE_1.1.0-SR2/simulide',
        timeout_s=120).verify(root / 'pair-setup/circuit.sim1', 'mega2560-63',
                              'atmega2560', candidate, candidate, plan, out / 'same-hex')
    report = result['report']
    if (report['circuit_source_sha256'] != previous['circuit_source_sha256'] or
            not report['matched_observations'] or not report['serial_matched'] or
            report.get('serial_timestamps_available') is not True or
            any(r['request']['firmware_sha256'] != selection['candidate_sha256']
                for r in report['runs'])):
        raise ValueError('Same-HEX/circuit UART/VCD identity changed')
    observations = []
    for side, run_row in zip(('original', 'reconstructed'), report['runs']):
        if (report[f'serial_{side}_hex'] != previous['serial_reconstructed_hex'] or
                report[f'serial_{side}_time_ps'] != previous['serial_reconstructed_time_ps'] or
                report[side]['signals'] != previous['reconstructed']['signals']):
            raise ValueError('Entry-address replay moved candidate UART/VCD anchors')
        raw = run_row['response']
        windows = validate_pc_entry_address_probes(
            raw, plan['pc_time_windows'], raw['flash_size_words'],
            selection['pc_entry_address_probes'], top_limit=16384)['windows']
        for old, new in zip(old_candidate['windows'], windows):
            comparable = {k: v for k, v in new.items() if k != 'entry_address_probes'}
            for value in (old, comparable):
                value['irq_partition']['irq_interior'].sort(key=lambda x: x['name'])
            if comparable != old:
                raise ValueError('Entry-address replay changed attested PC/IRQ budget')
        observations.append([row['entry_address_probes'] for row in windows])
    if observations[0] != observations[1]:
        raise ValueError('Same-HEX ABI address regions not repeatable')
    fixture = json.loads((root / 'abi-entry-fixture/replay/entry-address-smoke.json').read_text())
    if (fixture.get('status') != 'diagnostic_only' or fixture.get('same_hex_repeat') is not True or
            fixture.get('firmware_sha256') != hashlib.sha256(
                (root / 'abi-entry-fixture/control.hex').read_bytes()).hexdigest() or
            not all(fixture['observation']['counts'][i] > 0 for i in (0, 1, 2, 4)) or
            any(fixture['observation']['counts'][i] for i in (3, 5))):
        raise ValueError('Independent known-literal ABI fixture not attested')
    summary = {'status': 'diagnostic_only', 'equivalence_proven': False,
               'independent_328p_fixture_sha256': fixture['firmware_sha256'],
               'candidate_sha256': selection['candidate_sha256'],
               'same_hex_exact_repeat': True, 'regions': selection['regions'],
               'rows': [{'command': cmd, 'probes': observations[0][idx]}
                        for idx, cmd in ((2, 'I6'), (3, 'G5 S1000'))],
               'scope': 'Exact-Flash AVR-GCC noinline helper entry PCs, r25:r24 first uint16_t '
                        'arguments binned by exact generated virtual-memory bounds, with independent '
                        '328P known-literal positive control. Same-HEX UART/VCD/PC/IRQ preserved; '
                        'not exclusive helper costs, physical latency, logical operation counts, '
                        'cross-HEX equivalence or a proof of ABI for arbitrary builds.'}
    (out / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    return summary


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP'])), ensure_ascii=False))
