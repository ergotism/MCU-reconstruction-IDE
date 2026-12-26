"""Run one isolated compiler-only mem_read O2 trial on attested post-ready UART.

No product output is replaced. In particular a UART-byte match is not GPIO,
physical timing, path or full firmware equivalence.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from core.emulator.simulide_automation import SimulIDEAutomation, validate_uart_rx_trace
from tools.compare_simulide_pair import compare
from tools.measure_uart_response_window import response_window
from tools.probe_avr_mem_read_o2 import optimize_mem_read_source
from tools.probe_avr_memory_fastpath import build
from tools.summarize_simulide_baseline import summarize_run


def same_hex_control(*, runner: Path, circuit: Path, firmware: Path,
                     scenario: dict, earlier: dict, expected_sha256: str,
                     output: Path) -> dict:
    """Repeat one independently compiled image, also against prior pair evidence."""
    if hashlib.sha256(firmware.read_bytes()).hexdigest() != expected_sha256:
        raise ValueError('Repeated HEX digest changed')
    repeated = SimulIDEAutomation(runner, timeout_s=120).verify(
        circuit, 'mega2560-63', 'atmega2560', firmware, firmware, scenario, output)['report']
    if (repeated['runner_binary_sha256'] != earlier['runner_binary_sha256'] or
            repeated['circuit_source_sha256'] != earlier['circuit_source_sha256'] or
            not repeated['matched_observations'] or not repeated['serial_matched'] or
            repeated.get('serial_timestamps_available') is not True or
            ('serial_timing' in repeated and
             (repeated['serial_timing'].get('matched') is not True or
              repeated['serial_timing'].get('max_delta_ps') != 0)) or
            any(row['request']['firmware_sha256'] != expected_sha256 for row in repeated['runs'])):
        raise ValueError('Variant same-HEX runner/circuit/UART/VCD repeatability NOT_VERIFIED')
    for side in ('original', 'reconstructed'):
        if (repeated[f'serial_{side}_hex'] != earlier['serial_reconstructed_hex'] or
                repeated[f'serial_{side}_time_ps'] != earlier['serial_reconstructed_time_ps'] or
                repeated[side]['signals'] != earlier['reconstructed']['signals']):
            raise ValueError('Repeated variant differs from earlier independent pair in I/O/timing')
    return {'status': 'diagnostic_only', 'same_hex_exact_repeat': True,
            'firmware_sha256': expected_sha256,
            'scope': 'Same variant HEX and selected circuit/scenario, exact captured UART timestamps '
                     'and VCD signal structures across fresh runner processes; not cross-HEX equivalence.'}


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
    repeat = same_hex_control(runner=runner, circuit=circuit, firmware=variant,
                              scenario=plan, earlier=report,
                              expected_sha256=trial['variant_sha256'], output=out / 'same-hex')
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
               'same_hex_control': repeat,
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


def run_g26(root: Path) -> dict:
    """Cross-check the same distinct HEX on the active workload GPIO scenario."""
    from tools.assess_terminal_gpio_contract import write_assessment
    from tools.segment_terminal_gpio_latency import write_segmentation

    out = root / 'mem-read-o2-trial' / 'active-gpio'
    out.mkdir(parents=True, exist_ok=True)
    trial = json.loads((root / 'mem-read-o2-trial/experiment.json').read_text())
    if trial['status'] != 'built_unverified' or not (root / 'mem-read-o2-trial/summary.json').is_file():
        raise ValueError('Verified I6/G5 O2 HEX must precede active GPIO cross-check')
    variant = Path(trial['variant_hex'])
    product = json.loads((root / 'terminal-gpio-contract/assessment.json').read_text())
    plan = json.loads((root / 'terminal-gpio-contract/scenario.json').read_text())
    plan.pop('watch_flash_byte_addresses', None)  # observed reference-only PC positions
    if [x['text'] for x in plan['serial']['inputs']] != ['G26 S0 P0\n', 'G26 S1 P0\n']:
        raise ValueError('Selected active terminal workload changed')
    scenario = out / 'scenario.json'
    scenario.write_text(json.dumps(plan, indent=2) + '\n')
    runner = root / 'simulide-sr2/build-managed/executables/SimulIDE_1.1.0-SR2/simulide'
    circuit = root / 'pair-setup/circuit.sim1'
    original = root / 'reference/convey15.hex'
    manifest = compare(runner, circuit, 'mega2560-63', 'atmega2560', original,
                       variant, scenario, out / 'pair', timeout_s=120)
    if manifest['status'] == 'not_verified':
        raise ValueError('O2 active GPIO pair NOT_VERIFIED: ' + str(manifest.get('error')))
    measured = summarize_run(runner=runner, circuit=circuit, original=original,
                             candidate=variant, scenario=scenario,
                             manifest=out / 'pair/comparison.json')
    report = json.loads(Path(manifest['report_path']).read_text())
    repeat = same_hex_control(runner=runner, circuit=circuit, firmware=variant,
                              scenario=plan, earlier=report,
                              expected_sha256=trial['variant_sha256'], output=out / 'same-hex')
    marker = b'convey15 v2.4.0'
    raw = bytes.fromhex(report['serial_reconstructed_hex'])
    ready = raw.find(marker)
    start_ps = round(plan['serial']['inputs'][0]['time_s'] * 1e12)
    if (ready < 0 or report['serial_reconstructed_time_ps'][ready + len(marker) - 1] >= start_ps or
            measured['sides']['reconstructed']['rxen0_time_ps'] >= start_ps or
            measured['candidate_sha256'] != trial['variant_sha256'] or
            measured['original_sha256'] != product['original_sha256'] or
            product['candidate_sha256'] != trial['baseline_sha256'] or
            not report['serial_matched'] or
            any(report[f'physical_sp_{side}']['outside_sram_count']
                for side in ('original', 'reconstructed'))):
        raise ValueError('O2 active GPIO HEX/startup/UART/SP attestation failed')
    expected = b''.join(x['text'].encode('ascii') for x in plan['serial']['inputs'])
    for index, side in enumerate(('original', 'reconstructed')):
        trace = validate_uart_rx_trace(report['runs'][index]['response'], plan['duration_s'])
        if trace != report[f'uart_rx_{side}'] or trace['truncated'] or trace['overrun_count'] or \
                bytes(x['byte'] for x in trace['events'] if x['module'].endswith('USART0Rx')
                      and x['event'] == 'read') != expected:
            raise ValueError(f'{side}: active GPIO command RX read not attested')
    transitions = [
        {'input_index': 0, 'before': 0, 'after': 1, 'uart_response': 'G26: axis 0 driver=OFF'},
        {'input_index': 1, 'before': 1, 'after': 0, 'uart_response': 'G26: axis 0 driver=ON'},
    ]
    finding = write_assessment(measured, report, out / 'assessment.json',
                               signal='mega2560-63-PORTD7', transitions=transitions,
                               max_latency_s=.08)
    boundaries = write_segmentation(measured, report, finding, out / 'rx-gpio-boundaries.json')
    if (finding['status'] != 'diagnostic_only' or boundaries['status'] != 'diagnostic_only' or
            not all(finding['sides'][s]['observed'] for s in ('original', 'reconstructed'))):
        raise ValueError('O2 selected G26 GPIO/UART contract NOT_VERIFIED: '
                         + str(finding.get('reason', boundaries.get('reason'))))
    edges = [row['first_edge_s'] for row in finding['sides']['reconstructed']['transitions']]
    old = [row['first_edge_s'] for row in product['sides']['reconstructed']['transitions']]
    summary = {'status': 'diagnostic_only', 'equivalence_proven': False,
               'baseline_sha256': trial['baseline_sha256'], 'variant_sha256': trial['variant_sha256'],
               'full_captured_uart_match': True, 'same_hex_control': repeat,
               'selected_gpio_within_tolerance': finding['selected_output_edge_times_within_tolerance'],
               'variant_minus_product_selected_edges_s': [a - b for a, b in zip(edges, old)],
               'variant_minus_reference': boundaries['candidate_minus_original'],
               'scope': 'Only selected active G26 output, two post-ready terminal inputs, identical '
                        'captured UART and checked SRAM SP; not full I/O or firmware equivalence.'}
    (out / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    return summary
