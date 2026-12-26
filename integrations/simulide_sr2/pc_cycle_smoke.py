"""Same-HEX cycle-counter sanity check on independent AVR 328P and Mega fixtures.

No cross-MCU or cross-firmware time equivalence is inferred. Each MCU is
executed twice in fresh runner processes with its own connected circuit.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.emulator.simulide_automation import SimulIDEAutomation, validate_pc_irq_partition


def probe(runner: Path, circuit: Path, firmware: Path, output: Path, *,
          mcu: str, circ_id: str, channel: str, serial: dict | None = None,
          source_pin: str | None = None) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    scenario = {'duration_s': .012 if serial else .006, 'tolerance_s': .00002,
                'inputs': ([{'time_s': t, 'pinid': source_pin, 'value': v}
                            for t, v in ((0, 0), (.002, 1), (.004, 0))]
                           if source_pin else []), 'channels': {channel: channel},
                'pc_time_windows': [{'start_s': .004, 'end_s': .006} if serial
                                    else {'start_s': .0022, 'end_s': .0032}],
                'pc_time_irq_partition': True}
    if serial:
        scenario['serial'] = serial
    result = SimulIDEAutomation(runner, timeout_s=120).verify(
        circuit, circ_id, mcu, firmware, firmware, scenario, output)
    report = result['report']
    if not report['matched_observations'] or (serial and not report['serial_matched']):
        raise ValueError(f'{mcu} same-HEX I/O not repeatable in cycle smoke: '
                         f'mismatch_count={report.get("mismatch_count")}, '
                         f'serial_matched={report.get("serial_matched")}, '
                         f'report={result["report_path"]}')
    samples = []
    for run in report['runs']:
        reply = run['response']
        sample = validate_pc_irq_partition(reply, scenario['pc_time_windows'],
                                              reply['flash_size_words'])['windows'][0]
        if not sample['total_steps'] or not sample['total_scheduled_cycles']:
            raise ValueError(f'{mcu} no AVR CPU steps in requested window')
        samples.append({k: sample[k] for k in ('total_steps', 'total_scheduled_cycles',
                                               'other_steps', 'other_scheduled_cycles',
                                               'top_pcs', 'top_pc_scheduled_cycles', 'irq_partition')})
    if samples[0] != samples[1]:
        raise ValueError(f'{mcu} same-HEX PC cycle histogram not repeatable')
    report_data = {'status': 'diagnostic_only', 'equivalence_proven': False,
                   'mcu': mcu, 'firmware_sha256': report['runs'][0]['request']['firmware_sha256'],
                   'same_hex_cycle_histogram_repeatable': True,
                   'selected_window': scenario['pc_time_windows'][0],
                   'total_steps': samples[0]['total_steps'],
                   'total_scheduled_cycles': samples[0]['total_scheduled_cycles'],
                   'other_steps': samples[0]['other_steps'],
                   'other_scheduled_cycles': samples[0]['other_scheduled_cycles'],
                   'irq_partition': samples[0]['irq_partition'],
                   'scope': 'One independently compiled/synthetic AVR fixture, one bounded time window; '
                            'same-HEX runner repeatability, not cross-HEX I/O or physical CPU timing.'}
    (output / 'cycle-smoke.json').write_text(json.dumps(report_data, indent=2) + '\n')
    return report_data


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    for key in ('runner', 'circuit', 'firmware', 'output'):
        p.add_argument('--' + key, required=True, type=Path)
    for key in ('mcu', 'circ-id', 'channel'):
        p.add_argument('--' + key, required=True)
    p.add_argument('--serial-terminal-id')
    p.add_argument('--source-pin')
    args = p.parse_args()
    serial = {'terminal_id': args.serial_terminal_id, 'baudrate': 115200,
              'capture_from_s': 0, 'timing_tolerance_s': 0,
              'inputs': [{'time_s': .003, 'text': 'G5 S1000\n'}],
              'required_outputs': []} if args.serial_terminal_id else None
    print(json.dumps(probe(args.runner, args.circuit, args.firmware, args.output,
                           mcu=args.mcu, circ_id=args.circ_id, channel=args.channel,
                           serial=serial, source_pin=args.source_pin), indent=2))


if __name__ == '__main__':
    main()
