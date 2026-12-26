"""Run one isolated compiler-only mem_read O2 trial on attested post-ready UART.

No product output is replaced. In particular a UART-byte match is not GPIO,
physical timing, path or full firmware equivalence.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from core.emulator.simulide_automation import validate_uart_rx_trace
from tools.compare_simulide_pair import compare
from tools.measure_uart_response_window import response_window
from tools.probe_avr_mem_read_o2 import optimize_mem_read_source
from tools.probe_avr_memory_fastpath import build
from tools.summarize_simulide_baseline import summarize_run


def run(root: Path) -> dict:
    product = root / 'current-candidate/candidate.hex'
    original = root / 'reference/convey15.hex'
    out = root / 'mem-read-o2-trial'
    trial = build(root / 'current-candidate/generated.cpp', product, product, out,
                  transform=optimize_mem_read_source, retain_source=True,
                  change='Only out-of-line mem_read compiled with GCC optimize(O2), no product edit')
    if trial['status'] != 'built_unverified':
        raise ValueError('Isolated mem_read O2 HEX unavailable: ' + str(trial.get('reason')))
    variant = Path(trial['variant_hex'])
    scenario = root / 'io-readable-candidate/post-startup-scenario.json'
    plan = json.loads(scenario.read_text())
    schedule = plan['serial']['inputs']
    if [x['text'] for x in schedule] != ['I6\n', 'G5 S1000\n']:
        raise ValueError('Selected post-ready terminal commands changed')
    runner = root / 'simulide-sr2/build-managed/executables/SimulIDE_1.1.0-SR2/simulide'
    circuit = root / 'pair-setup/circuit.sim1'
    manifest = compare(runner, circuit, 'mega2560-63', 'atmega2560', original,
                       variant, scenario, out / 'pair', timeout_s=120)
    if manifest['status'] == 'not_verified':
        raise ValueError('Isolated mem_read O2 pair NOT_VERIFIED: ' + str(manifest.get('error')))
    measured = summarize_run(runner=runner, circuit=circuit, original=original,
                             candidate=variant, scenario=scenario,
                             manifest=out / 'pair/comparison.json')
    report = json.loads(Path(manifest['report_path']).read_text())
    prior = json.loads((root / 'uart-command-latency/summary.json').read_text())['product']
    if (measured['original_sha256'] != prior['original_sha256'] or
            measured['candidate_sha256'] != trial['variant_sha256'] or
            trial['baseline_sha256'] != prior['candidate_sha256'] or
            not report['serial_matched'] or
            any(report[f'physical_sp_{side}']['outside_sram_count']
                for side in ('original', 'reconstructed'))):
        raise ValueError('I6/G5 trial HEX/UART/physical-SP identity unavailable')
    bounds = [round(x['time_s'] * 1e12) for x in schedule]
    bounds.append(round(plan['duration_s'] * 1e12))
    expected = b''.join(x['text'].encode('ascii') for x in schedule)
    labels = (('I6', b'convey15 v2.4.0'), ('G5 S1000', b'G5: speed=1000'))
    rows = {}
    for i, side in enumerate(('original', 'reconstructed')):
        raw = bytes.fromhex(report[f'serial_{side}_hex'])
        times = report[f'serial_{side}_time_ps']
        marker = raw.find(b'convey15 v2.4.0')
        trace = validate_uart_rx_trace(report['runs'][i]['response'], plan['duration_s'])
        if (marker < 0 or times[marker + len(b'convey15 v2.4.0') - 1] >= bounds[0] or
                measured['sides'][side]['rxen0_time_ps'] >= bounds[0] or
                not measured['sides'][side]['input_at_decoder'] or
                trace != report[f'uart_rx_{side}'] or trace['truncated'] or trace['overrun_count']):
            raise ValueError(f'{side}: not observably ready or UART RX unverified')
        decoded = [e for e in trace['events'] if e['module'].endswith('USART0Rx')
                   and e['event'] == 'decoded']
        reads = [e for e in trace['events'] if e['module'].endswith('USART0Rx')
                 and e['event'] == 'read']
        if bytes(e['byte'] for e in decoded) != expected or bytes(e['byte'] for e in reads) != expected:
            raise ValueError(f'{side}: selected terminal bytes not delivered and read')
        rows[side] = {}
        offset = 0
        for j, (label, fragment) in enumerate(labels):
            offset += len(schedule[j]['text'].encode('ascii'))
            tx = response_window(raw, times, fragment, bounds[j], bounds[j + 1])
            last_read = reads[offset - 1]['time_ps']
            if not bounds[j] <= decoded[offset - 1]['time_ps'] <= last_read < tx['start_ps']:
                raise ValueError(f'{side}: UDR read / TX ordering shifted')
            rows[side][label] = {**tx, 'last_hardware_udr_read_ps': last_read}
    if any(rows['original'][label][field] != prior['sides']['original'][label][field]
           for label, _ in labels for field in ('start_ps', 'end_ps', 'last_hardware_udr_read_ps')):
        raise ValueError('Reference response anchors changed versus product trial')
    summary = {'status': 'diagnostic_only', 'equivalence_proven': False,
               'baseline_sha256': trial['baseline_sha256'], 'variant_sha256': trial['variant_sha256'],
               'full_captured_uart_match': True, 'vcd_mismatch_count': report['mismatch_count'],
               'commands': {label: {
                   'variant_minus_product_tx_start_s':
                       (rows['reconstructed'][label]['start_ps'] -
                        prior['sides']['reconstructed'][label]['start_ps']) * 1e-12,
                   'variant_minus_reference_tx_start_s':
                       (rows['reconstructed'][label]['start_ps'] - rows['original'][label]['start_ps']) * 1e-12,
                   'variant_minus_product_udr_to_tx_s':
                       ((rows['reconstructed'][label]['start_ps'] -
                         rows['reconstructed'][label]['last_hardware_udr_read_ps']) -
                        (prior['sides']['reconstructed'][label]['start_ps'] -
                         prior['sides']['reconstructed'][label]['last_hardware_udr_read_ps'])) * 1e-12}
                   for label, _ in labels},
               'scope': 'One separately compiled O2 mem_read helper on selected post-ready I6/G5 '
                        'UART; identical full captured text, chosen RX/TX anchors and physical SP. '
                        'Not GPIO, all-I/O timing, exclusive helper cost or firmware equivalence.'}
    (out / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    return summary


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP'])), ensure_ascii=False))
