"""Re-run a pinned Arduino String/GPIO fixture on two distinct compiled HEXs.

The selected input/output contract is fixture-scoped. An observed waveform is
not a cause attribution, a speed optimization or whole-firmware equivalence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.assess_terminal_gpio_contract import write_assessment
from tools.compare_simulide_pair import compare
from tools.probe_avr_post_startup import attested_plan
from tools.profile_pc_latency_windows import prepare_windows, write_assessment as assess_pc_windows
from tools.probe_avr_memory_fastpath import build as build_variant
from tools.probe_avr_stack_inline import (inline_virtual_stack_source, optimize_virtual_stack_source,
                                          optimize_return_pop_source)
from tools.summarize_simulide_baseline import summarize_run
from tools.segment_terminal_gpio_latency import write_segmentation


_FIXTURES = {
    'string': ('arduino-line-gpio', 'arduino_line_gpio_smoke.ino.hex'),
    'static': ('arduino-line-gpio-static', 'arduino_line_gpio_static_smoke.ino.hex'),
}


def run(root: Path, fixture: str = 'string') -> dict:
    if fixture not in _FIXTURES:
        raise ValueError('Only the explicitly compiled fixture variants are supported')
    folder, filename = _FIXTURES[fixture]
    out = root / folder
    diag = json.loads((out / 'reconstruction/diagnostic.json').read_text())
    candidate = out / 'reconstruction/candidate.hex'
    if diag['status'] != 'candidate_unverified' or not candidate.is_file():
        raise ValueError(f'Line/heap fixture could not reconstruct: {diag.get("status")}: '
                         f'{str(diag.get("unsupported_reasons", diag.get("error")))[:350]}')
    original = out / 'output' / filename
    circuit = root / 'pair-setup/circuit.sim1'
    runner = root / 'simulide-sr2/build-managed/executables/SimulIDE_1.1.0-SR2/simulide'
    mcu = 'mega2560-63'
    pin = f'{mcu}-PORTD7'  # Board D38 in this fixture only.
    base = {'duration_s': .4, 'tolerance_s': .00002, 'inputs': [],
            'channels': {pin: pin, f'{mcu}-PORTE1': f'{mcu}-PORTE1'},
            'serial': {'terminal_id': 'SerialTerm-901', 'baudrate': 115200,
                       'capture_from_s': 0,
                       'inputs': [{'time_s': .25, 'text': 'X\n'}],
                       'required_outputs': []}}
    baseline = out / 'baseline.json'
    baseline.write_text(json.dumps(base))
    manifest = compare(runner, circuit, mcu, 'atmega2560', original, candidate,
                       baseline, out / 'baseline', timeout_s=120)
    if manifest['status'] == 'not_verified':
        raise ValueError(f'Line/heap baseline NOT_VERIFIED: {manifest.get("error")}')
    plan, evidence = attested_plan(
        runner=runner, circuit=circuit, original=original,
        comparisons=[(candidate, baseline, out / 'baseline/comparison.json')],
        base=base, marker=b'READY', margin_s=.02,
        commands=['G26 S0 P0\n', 'G26 S1 P0\n'], gap_s=.2, tail_s=.35)
    watch_labels = {}
    if fixture == 'string' and (root / 'signatures/report.json').is_file():
        signatures = json.loads((root / 'signatures/report.json').read_text())
        digest = hashlib.sha256(original.read_bytes()).hexdigest()
        samples = [s for s in signatures['samples'] if s['label'] == 'String-line-gpio']
        if signatures['status'] != 'diagnostic_only' or len(samples) != 1 or samples[0]['hex_sha256'] != digest:
            raise ValueError('Signature holdout does not attest to the String fixture HEX')
        checks = [c for c in signatures['holdout_checks']
                  if c['sample'] == 'String-line-gpio' and c['classification'] == 'elf_confirmed_exact']
        # These addresses belong ONLY to the original HEX. The separate IR HEX
        # is watched at the same numeric offsets for transport attestation, not
        # function identity or a cross-image coverage comparison.
        addresses = sorted({address for c in checks for address in
                            [*c['matches_at_byte_addresses'],
                             *c['possible_direct_calls']['possible_direct_call_byte_addresses']]})
        if not addresses or len(addresses) > 16:
            raise ValueError('Expected 1..16 holdout Flash entries/direct-call encodings')
        for check in checks:
            for address in check['matches_at_byte_addresses']:
                watch_labels[address] = f'{check["symbol"]}:entry'
            for address in check['possible_direct_calls']['possible_direct_call_byte_addresses']:
                watch_labels[address] = f'{check["symbol"]}:possible-direct-call'
        plan['watch_flash_byte_addresses'] = addresses
    scenario = out / 'scenario.json'
    scenario.write_text(json.dumps(plan, indent=2) + '\n')
    (out / 'readiness.json').write_text(json.dumps(evidence, indent=2) + '\n')
    run = compare(runner, circuit, mcu, 'atmega2560', original, candidate,
                  scenario, out / 'pair', timeout_s=120)
    if run['status'] == 'not_verified':
        raise ValueError(f'Line/heap pair NOT_VERIFIED: {run.get("error")}')
    measured = summarize_run(runner=runner, circuit=circuit, original=original,
                             candidate=candidate, scenario=scenario,
                             manifest=out / 'pair/comparison.json')
    report = json.loads(Path(run['report_path']).read_text())
    if 'watch_flash_byte_addresses' in plan:
        watches = report['runs'][0]['response']['selected_flash_pc_watch']['windows']
        print(f'::notice title=String-fixture selected original-HEX PC observations (NOT calls)::'
              f'{[(w["byte_address"], watch_labels[w["byte_address"]], [x["steps"] for x in w["windows"]]) for w in watches]}; '
              f'window 0 before first command; subsequent windows start at terminal input times; '
              f'candidate HEX at same offsets has no shared symbol identity')
    expected = [
        {'input_index': 0, 'before': 0, 'after': 1,
         'uart_response': 'G26: axis 0 driver=OFF'},
        {'input_index': 1, 'before': 1, 'after': 0,
         'uart_response': 'G26: axis 0 driver=ON'},
    ]
    finding = write_assessment(measured, report, out / 'assessment.json',
                               signal=pin, transitions=expected, max_latency_s=.12)
    if finding['status'] != 'diagnostic_only':
        raise ValueError(f'Line/heap assessment NOT_VERIFIED: {finding.get("reason")}')
    if not finding['sides']['original']['observed']:
        raise ValueError('Original Arduino String fixture failed selected terminal/GPIO contract')
    boundaries = write_segmentation(measured, report, finding, out / 'rx-gpio-boundaries.json')
    print(f'::notice title=Attested RX-to-GPIO boundaries (NOT parser timing)::'
          f'status={boundaries["status"]}, '
          f'deltas={str(boundaries.get("candidate_minus_original"))[:1050]}, '
          f'reason={boundaries.get("reason")}; no per-source-line or ISR-cost attribution')
    if boundaries['status'] != 'diagnostic_only':
        raise ValueError(f'Line/heap RX-to-GPIO boundary NOT_VERIFIED: {boundaries.get("reason")}')
    replay, labels = prepare_windows(plan, boundaries)
    replay_path = out / 'pc-window-scenario.json'
    replay_path.write_text(json.dumps(replay, indent=2) + '\n')
    window_pair = compare(runner, circuit, mcu, 'atmega2560', original, candidate,
                          replay_path, out / 'pc-window-pair', timeout_s=120)
    if window_pair['status'] == 'not_verified':
        raise ValueError(f'Line/heap PC window replay NOT_VERIFIED: {window_pair.get("error")}')
    replay_measured = summarize_run(runner=runner, circuit=circuit, original=original,
                                    candidate=candidate, scenario=replay_path,
                                    manifest=out / 'pc-window-pair/comparison.json')
    replay_report = json.loads(Path(window_pair['report_path']).read_text())
    replay_gpio = write_assessment(replay_measured, replay_report, out / 'pc-window-gpio.json',
                                   signal=pin, transitions=expected, max_latency_s=.12)
    replay_boundaries = write_segmentation(replay_measured, replay_report, replay_gpio,
                                           out / 'pc-window-boundaries.json')
    pc_finding = assess_pc_windows(boundaries, replay_boundaries, labels, replay_report,
                                   measured['original_sha256'], measured['candidate_sha256'],
                                   out / 'pc-window-histograms.json')
    if pc_finding['status'] != 'diagnostic_only':
        raise ValueError(f'Line/heap PC window NOT_VERIFIED: {pc_finding.get("reason")}')
    summary = [(r['firmware'], r['command_index'], r['total_steps'],
                r['distinct_pcs'], r['top_pcs'][:5]) for r in pc_finding['rows']]
    print(f'::notice title=Arduino {fixture} UDR-to-GPIO PC windows (NOT costs)::'
          f'{summary}; own-image PCs only, no source attribution')
    for trial_name, transform in (('stack-inline', inline_virtual_stack_source),
                                  ('stack-o2', optimize_virtual_stack_source),
                                  ('return-pop-o2', optimize_return_pop_source)):
        experiment = out / trial_name
        variant = build_variant(out / 'reconstruction/generated.cpp', candidate, candidate, experiment,
                                transform=transform,
                                change=f'{trial_name}: virtual push8/pop8 only, no product emitter change')
        if variant['status'] != 'built_unverified':
            raise ValueError(f'{trial_name} fixture NOT_VERIFIED: {variant.get("reason")}')
        alternative = Path(variant['variant_hex'])
        trial = compare(runner, circuit, mcu, 'atmega2560', original, alternative,
                        scenario, experiment / 'pair', timeout_s=120)
        if trial['status'] == 'not_verified':
            raise ValueError(f'Virtual stack trial pair NOT_VERIFIED: {trial.get("error")}')
        trial_measured = summarize_run(runner=runner, circuit=circuit, original=original,
                                       candidate=alternative, scenario=scenario,
                                       manifest=experiment / 'pair/comparison.json')
        trial_report = json.loads(Path(trial['report_path']).read_text())
        if trial_name == 'return-pop-o2' and not trial_report['serial_matched']:
            raise ValueError('Return-pop trial full captured UART differs from original fixture')
        trial_tx = bytes.fromhex(trial_report['serial_reconstructed_hex'])
        ready = trial_tx.find(b'READY')
        input_ps = round(plan['serial']['inputs'][0]['time_s'] * 1e12)
        if (ready < 0 or trial_report['serial_reconstructed_time_ps'][ready + 4] >= input_ps or
                trial_measured['sides']['reconstructed']['rxen0_time_ps'] >= input_ps or
                not trial_measured['sides']['reconstructed']['input_at_decoder']):
            raise ValueError('Virtual stack trial fixture not observably ready before commands')
        trial_assessment = write_assessment(trial_measured, trial_report,
                                            experiment / 'assessment.json', signal=pin,
                                            transitions=expected, max_latency_s=.12)
        trial_boundaries = write_segmentation(trial_measured, trial_report, trial_assessment,
                                              experiment / 'rx-gpio-boundaries.json')
        if trial_boundaries['status'] != 'diagnostic_only':
            raise ValueError(f'Virtual stack trial RX-to-GPIO NOT_VERIFIED: {trial_boundaries.get("reason")}')
        for side in ('original', 'reconstructed'):
            if trial_report[f'physical_sp_{side}']['outside_sram_count']:
                raise ValueError(f'Virtual stack trial {side} physical stack left SRAM')
        if not trial_assessment['sides']['reconstructed']['observed']:
            raise ValueError('Virtual stack trial fixture did not exhibit selected UART/GPIO contract')
        edges = [item['first_edge_s'] for item in trial_assessment['sides']['reconstructed']['transitions']]
        previous = [item['first_edge_s'] for item in finding['sides']['reconstructed']['transitions']]
        print(f'::notice title=Arduino {fixture} virtual stack trial (NOT product timing PASS)::'
              f'variant={trial_name}, variant-vs-original={trial_boundaries["candidate_minus_original"]}, '
              f'variant-minus-current-edge-s={[a-b for a, b in zip(edges, previous)]}; '
              f'physical SP in SRAM, selected responses/transitions observed; no universal equivalence')
    return finding


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--fixture', choices=tuple(_FIXTURES), default='string')
    args = parser.parse_args()
    try:
        result = run(args.root, fixture=args.fixture)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'::error title=Arduino String GPIO probe failed::{type(exc).__name__}: {exc}')
        return 2
    original, candidate = result['sides']['original'], result['sides']['reconstructed']
    print(f'::notice title=Independent Arduino {args.fixture} line to GPIO (not firmware equivalence)::'
          f'original={original}, candidate={candidate}, '
          f'edge-time-within-tolerance={result["selected_output_edge_times_within_tolerance"]}; '
          f'no attribution of differences to String, Arduino core or GPIO alone')
    return 0


if __name__ == '__main__':
    sys.exit(main())
