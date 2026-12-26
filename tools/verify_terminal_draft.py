"""Run typed terminal lines only after a separately observed startup boundary.

This is a selected-circuit, selected-marker diagnostic, not a universal
readiness detector or proof of full firmware equivalence. The physical COM
port is never opened. Each baseline and final run uses two distinct HEXs.
"""
from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

from core.emulator.simulide_automation import validate_scenario
from core.emulator.simulide_inspector import inspect_circuit
from tools.compare_simulide_pair import compare
from tools.measure_uart_response_window import response_window
from tools.probe_avr_post_startup import attested_plan


def attest_final_startup(report: dict, marker: bytes, first_input_ps: int) -> dict:
    """Recheck observed startup in the fresh replay, not only the baseline runs."""
    evidence = {}
    for side in ('original', 'reconstructed'):
        try:
            raw = bytes.fromhex(report[f'serial_{side}_hex'])
            times = report[f'serial_{side}_time_ps']
            rxen_trace = report[f'uart_rx_enable_{side}']
            events = rxen_trace['events']
            if (rxen_trace['truncated'] and
                    (not events or events[-1]['time_ps'] <= first_input_ps)):
                raise ValueError('RXEN history truncated before first input')
            index = raw.find(marker)
            if (index < 0 or len(times) != len(raw) or
                    type(first_input_ps) is not int or first_input_ps <= 0 or
                    times[index + len(marker) - 1] >= first_input_ps):
                raise ValueError('startup marker absent or not wholly before first input')
            changes = [item for item in events if item['module'].endswith('USART0')
                       and item['time_ps'] <= first_input_ps]
            first_enable = next((item for item in changes
                                 if item['enabled'] and item['time_ps'] < first_input_ps), None)
            if first_enable is None or not changes[-1]['enabled']:
                raise ValueError('USART0 RXEN not enabled before first input')
            evidence[side] = {'marker_end_ps': times[index + len(marker) - 1],
                              'first_rxen0_ps': first_enable['time_ps']}
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise ValueError(f'Final replay startup {side} NOT_VERIFIED: {exc}') from exc
    return {'status': 'diagnostic_only', 'equivalence_proven': False,
            'first_input_ps': first_input_ps, 'sides': evidence,
            'scope': 'Final fresh replay observed marker and RXEN0 before input; '
                     'not universal parser/peripheral readiness'}


def verify_terminal_draft(*, runner: Path, circuit: Path, circ_id: str, mcu: str,
                          original: Path, candidate: Path, base: dict,
                          commands: list[str], marker: str, output: Path,
                          margin_s: float = .02, gap_s: float = .2,
                          tail_s: float = .35,
                          response_fragments: list[str] | None = None) -> dict:
    """Fail closed if the explicitly chosen marker is not seen before input.

    The baseline sends a newline near the *end* of its separate observation
    run. It need not be semantically inert for arbitrary firmware: it only
    marks a probe boundary, never an assumption that the application is ready.
    The fresh final replay rechecks marker and RXEN0. Its schedule is calculated only
    from observed RXEN0 and marker timestamps on both images. UART marker
    semantics belong to the user and the selected firmware, not this API.
    """
    if (not isinstance(marker, str) or not marker.isascii() or
            not 1 <= len(marker) <= 256 or any(ord(c) < 32 or ord(c) > 126 for c in marker)):
        raise ValueError('Explicit printable ASCII startup marker required')
    if (not isinstance(commands, list) or not 1 <= len(commands) <= 100 or
            any(not isinstance(x, str) for x in commands)):
        raise ValueError('1..100 terminal commands required')
    if response_fragments is not None and (not isinstance(response_fragments, list) or
            len(response_fragments) != len(commands) or
            any(not isinstance(x, str) or not x.isascii() or not 1 <= len(x) <= 256
                or any(ord(ch) < 32 and ch not in '\r\n' for ch in x)
                for x in response_fragments)):
        raise ValueError('One nonempty ASCII response fragment per command required')
    runner, circuit, original, candidate, output = map(Path, (runner, circuit, original, candidate, output))
    draft = deepcopy(base)
    if 'serial' not in draft or not isinstance(draft['serial'], dict):
        raise ValueError('Connect and configure a circuit SerialTerm before running a terminal draft')
    # Validate physical circuit wiring, channels and user-selected base metadata.
    # The template's old input texts/times are not used as commands or readiness.
    duration = draft.get('duration_s')
    if type(duration) not in (int, float) or not 0 < duration <= 300:
        raise ValueError('Choose a positive baseline observation duration (max 300 s)')
    if duration < .2:
        raise ValueError('Baseline needs at least 0.2 s to observe startup before a late newline probe')
    probe_s = round(duration - .1, 6)
    draft['serial']['capture_from_s'] = 0  # include early TX marker
    draft['serial']['inputs'] = [{'time_s': probe_s, 'text': '\n'}]
    draft['serial']['required_outputs'] = []
    draft['serial'].pop('timing_tolerance_s', None)  # baseline only locates startup
    draft['serial'].pop('timing_diagnostic_from_s', None)
    baseline = validate_scenario(draft, inspect_circuit(circuit), circ_id)
    output.mkdir(parents=True, exist_ok=True)
    probe = output / 'baseline-scenario.json'
    probe.write_text(json.dumps(baseline, ensure_ascii=False, indent=2) + '\n')
    baseline_manifest = compare(runner, circuit, circ_id, mcu, original, candidate,
                                probe, output / 'baseline')
    if baseline_manifest['status'] == 'not_verified':
        raise ValueError('Startup baseline NOT_VERIFIED: ' + baseline_manifest.get('error', 'unknown')[:400])
    # Retain the configured VCD channels and output expectations for the final
    # replay, but use the same validated baseline metadata for attested_plan.
    configured = deepcopy(baseline)
    configured['serial']['capture_from_s'] = base['serial'].get('capture_from_s', 0)
    configured['serial']['required_outputs'] = base['serial'].get('required_outputs', [])
    configured['serial']['timing_tolerance_s'] = base['serial'].get('timing_tolerance_s',
                                                                   base['tolerance_s'])
    plan, evidence = attested_plan(
        runner=runner, circuit=circuit, original=original,
        comparisons=[(candidate, probe, output / 'baseline/comparison.json')],
        base=configured, marker=marker.encode('ascii'), margin_s=margin_s,
        commands=commands, gap_s=gap_s, tail_s=tail_s)
    # The selected marker must be present before the baseline probe for BOTH
    # images. No assumption about e.g. 25 ms boot or parser readiness is made.
    # This *additional* post-input summary does not waive full-stream TX timing.
    plan['serial']['timing_diagnostic_from_s'] = evidence['first_input_s']
    plan = validate_scenario(plan, inspect_circuit(circuit), circ_id)
    scheduled = output / 'scenario.json'
    scheduled.write_text(json.dumps(plan, ensure_ascii=False, indent=2) + '\n')
    (output / 'readiness.json').write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    final_manifest = compare(runner, circuit, circ_id, mcu, original, candidate,
                             scheduled, output / 'terminal-pair')
    if final_manifest['status'] == 'not_verified':
        raise ValueError('Post-startup terminal replay NOT_VERIFIED: ' + final_manifest.get('error', 'unknown')[:400])
    report_path = Path(final_manifest['report_path'])
    report = json.loads(report_path.read_text())
    # The generic runner already attests the complete VCD, UART and RX trace.
    # Explicitly refuse to label inputs as tested if the replay lost a byte.
    if any(report[f'uart_rx_delivery_{side}']['complete'] is not True
           for side in ('original', 'reconstructed')):
        raise ValueError('Post-startup terminal RX delivery incomplete: NOT_VERIFIED')
    final_startup = attest_final_startup(
        report, marker.encode('ascii'), round(plan['serial']['inputs'][0]['time_s'] * 1e12))
    (output / 'final-startup.json').write_text(json.dumps(final_startup, indent=2) + '\n')
    response_evidence = None
    if response_fragments is not None:
        schedule = plan['serial']['inputs']
        bounds = [round(item['time_s'] * 1e12) for item in schedule]
        bounds.append(round(plan['duration_s'] * 1e12))
        rows = []
        for index, fragment in enumerate(response_fragments):
            windows = {}
            for side in ('original', 'reconstructed'):
                try:
                    windows[side] = response_window(
                        bytes.fromhex(report[f'serial_{side}_hex']),
                        report[f'serial_{side}_time_ps'], fragment.encode('ascii'),
                        bounds[index], bounds[index + 1])
                except (KeyError, ValueError) as exc:
                    raise ValueError(f'Command {index} {side} response NOT_VERIFIED: {exc}') from exc
            rows.append({'command_index': index, 'input_time_ps': bounds[index],
                         'window_end_ps': bounds[index + 1],
                         'original': windows['original'],
                         'reconstructed': windows['reconstructed'],
                         'candidate_minus_reference_start_ps':
                             windows['reconstructed']['start_ps'] - windows['original']['start_ps'],
                         'candidate_minus_reference_end_ps':
                             windows['reconstructed']['end_ps'] - windows['original']['end_ps']})
        response_evidence = {'status': 'diagnostic_only', 'equivalence_proven': False,
                             'scope': 'Selected TX fragments in input-to-next-input windows, '
                                      'not proof of RX causality, parser cost or whole response',
                             'rows': rows}
        (output / 'command-response-windows.json').write_text(
            json.dumps(response_evidence, ensure_ascii=False, indent=2) + '\n')
    return {'report': report, 'report_path': str(report_path),
            'readiness_path': str(output / 'readiness.json'),
            'final_startup_path': str(output / 'final-startup.json'),
            'scenario_path': str(scheduled), 'equivalence_proven': False,
            'final_startup': final_startup,
            'command_response_windows': response_evidence}
