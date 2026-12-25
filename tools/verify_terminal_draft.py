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
from tools.probe_avr_post_startup import attested_plan


def verify_terminal_draft(*, runner: Path, circuit: Path, circ_id: str, mcu: str,
                          original: Path, candidate: Path, base: dict,
                          commands: list[str], marker: str, output: Path,
                          margin_s: float = .02, gap_s: float = .2,
                          tail_s: float = .35) -> dict:
    """Fail closed if the explicitly chosen marker is not seen before input.

    The baseline sends an inert newline near the *end* of the configured
    observation period. This is a probe boundary, never an assumption that the
    application is ready then. The final input schedule is calculated only
    from observed RXEN0 and marker timestamps on both images. UART marker
    semantics belong to the user and the selected firmware, not this API.
    """
    if (not isinstance(marker, str) or not marker.isascii() or
            not 1 <= len(marker) <= 256 or any(ord(c) < 32 or ord(c) > 126 for c in marker)):
        raise ValueError('Explicit printable ASCII startup marker required')
    if (not isinstance(commands, list) or not 1 <= len(commands) <= 100 or
            any(not isinstance(x, str) for x in commands)):
        raise ValueError('1..100 terminal commands required')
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
    return {'report': report, 'report_path': str(report_path),
            'readiness_path': str(output / 'readiness.json'),
            'scenario_path': str(scheduled), 'equivalence_proven': False}
