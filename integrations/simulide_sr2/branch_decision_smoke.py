"""Same-HEX positive control for both AVR BRxx outcomes on independent 328P."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.emulator.simulide_automation import SimulIDEAutomation, validate_pc_branch_watch


def run(runner: Path, circuit: Path, firmware: Path, elf: Path, output: Path) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    symbols = subprocess.run(['avr-nm', '-n', str(elf)], capture_output=True,
                             text=True, check=True, timeout=15).stdout
    addresses = [int(m.group(1), 16) for line in symbols.splitlines()
                 if (m := re.fullmatch(r'([0-9a-fA-F]+) [Tt] branch_decision', line))]
    if len(addresses) != 1 or addresses[0] % 2:
        raise ValueError('Exactly one aligned BRxx fixture symbol required')
    pc = addresses[0] // 2
    window = {'start_s': .0022, 'end_s': .0032}
    scenario = {'duration_s': .006, 'tolerance_s': .00002,
                'inputs': [{'time_s': t, 'pinid': 'Voltage Source-900-outPin', 'value': v}
                           for t, v in ((0, 0), (.002, 1), (.004, 0))],
                'channels': {'mega328-109-PORTB0': 'mega328-109-PORTB0'},
                'pc_time_windows': [window], 'pc_time_irq_partition': True,
                'pc_time_branch_words': [pc]}
    result = SimulIDEAutomation(runner, timeout_s=120).verify(
        circuit, 'mega328-109', 'atmega328p', firmware, firmware, scenario, output)
    report = result['report']
    if not report['matched_observations']:
        raise ValueError('Independent BRxx same-HEX VCD output not repeatable: '
                         f'mismatches={report.get("mismatches", [])[:3]} '
                         f'inconclusive={report.get("inconclusive_channels", [])[:3]} '
                         f'count={report.get("mismatch_count")}; report={result["report_path"]}')
    decisions = []
    for side in report['runs']:
        raw = side['response']
        row = validate_pc_branch_watch(raw, [window], raw['flash_size_words'], [pc])['windows'][0]
        decision = row['branch_watch'][0]
        if (not decision['taken'] or not decision['fallthrough'] or row['other_steps'] or
                row['irq_partition']['entries'] or row['irq_partition']['exits']):
            raise ValueError('Independent 328P BRxx positive and negative paths not observed')
        decisions.append({'steps': row['total_steps'], 'cycles': row['total_scheduled_cycles'],
                          **decision})
    if decisions[0] != decisions[1]:
        raise ValueError('Independent same-HEX 328P branch decisions not repeatable')
    finding = {'status': 'diagnostic_only', 'equivalence_proven': False,
               'firmware_sha256': hashlib.sha256(firmware.read_bytes()).hexdigest(),
               'mcu': 'atmega328p', 'window': window, 'same_hex_repeat': True,
               'decision': decisions[0],
               'scope': 'One test-only 328P single-word BRxx with both outcomes; no parser, '
                        'virtual memory address classification or cross-HEX equivalence.'}
    (output / 'branch-smoke.json').write_text(json.dumps(finding, indent=2) + '\n')
    return finding


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ('runner', 'circuit', 'firmware', 'elf', 'output'):
        p.add_argument('--' + key, type=Path, required=True)
    args = p.parse_args()
    print(json.dumps(run(**vars(args)), indent=2))


if __name__ == '__main__':
    main()
