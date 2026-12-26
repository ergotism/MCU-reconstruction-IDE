"""Independent 328P AVR-GCC r25:r24 fixture with known literal entry arguments."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.emulator.simulide_automation import SimulIDEAutomation, validate_pc_entry_address_probes


def run(runner: Path, circuit: Path, firmware: Path, elf: Path, output: Path) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    symbols = subprocess.run(['avr-nm', '-n', str(elf)], capture_output=True,
                             text=True, check=True, timeout=15).stdout
    addresses = [int(m[1], 16) for line in symbols.splitlines()
                 if (m := re.fullmatch(r'([0-9a-fA-F]+) [Tt] address_entry', line))]
    if len(addresses) != 1 or addresses[0] % 2:
        raise ValueError('Exactly one non-cloned, aligned AVR-GCC ABI entry symbol required')
    probe = {'pc_word': addresses[0] // 2, 'ram_start': 0x100, 'data_end': 0x300,
             'stack_start': 0x300, 'stack_end': 0x900}
    window = {'start_s': .001, 'end_s': .002}
    scenario = {'duration_s': .003, 'tolerance_s': .00002, 'inputs': [],
                'channels': {'mega328-109-PORTB0': 'mega328-109-PORTB0'},
                'pc_time_windows': [window], 'pc_time_irq_partition': True,
                'pc_entry_address_probes': [probe]}
    result = SimulIDEAutomation(runner, timeout_s=120).verify(
        circuit, 'mega328-109', 'atmega328p', firmware, firmware, scenario, output)
    report = result['report']
    if not report['matched_observations']:
        raise ValueError('328P ABI fixture same-HEX active PB0 mismatch or inconclusive')
    observations = []
    for side in report['runs']:
        raw = side['response']
        row = validate_pc_entry_address_probes(raw, [window], raw['flash_size_words'],
                                               [probe])['windows'][0]
        counts = row['entry_address_probes'][0]['regions']
        if (any(not counts[i] for i in (0, 1, 2, 4)) or counts[3] or counts[5] or
                row['irq_partition']['entries'] or row['irq_partition']['exits']):
            raise ValueError('Known literal arguments did not populate exact ABI regions')
        observations.append({'steps': row['total_steps'], 'cycles': row['total_scheduled_cycles'],
                             'counts': counts})
    if observations[0] != observations[1]:
        raise ValueError('Independent same-HEX ABI region counts not repeatable')
    finding = {'status': 'diagnostic_only', 'equivalence_proven': False,
               'firmware_sha256': hashlib.sha256(firmware.read_bytes()).hexdigest(),
               'mcu': 'atmega328p', 'window': window, 'same_hex_repeat': True,
               'observation': observations[0],
               'scope': 'Only exact compiled 328P entry-argument fixture, positive controls '
                        'register/IO/virtual-data/virtual-stack bins; not arbitrary firmware '
                        'ABI correctness, exclusive cost or cross-HEX equivalence.'}
    (output / 'entry-address-smoke.json').write_text(json.dumps(finding, indent=2) + '\n')
    return finding


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('runner', 'circuit', 'firmware', 'elf', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    print(json.dumps(run(**vars(parser.parse_args())), indent=2))
