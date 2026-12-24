"""Build a shared terminal schedule *after observed startup*, not a boot deadline.

RXEN0 proves only the UART receiver is enabled. A fixture-provided, observed
TX marker supplies an additional application-level boundary; neither proves
that all peripherals or application features are ready. Never infer a marker
from firmware names or turn this into a generic readiness API.
"""
from __future__ import annotations

import hashlib
import json
from math import isfinite
from pathlib import Path

from integrations.simulide_sr2.terminal_scenarios import scheduled_commands
from tools.summarize_simulide_baseline import BaselineError, summarize_run


def post_startup_plan(*, base: dict, observations: list[dict], marker: bytes,
                      margin_s: float, commands: list[str], gap_s: float,
                      tail_s: float) -> tuple[dict, dict]:
    """Use fully attested two-HEX observations, all for the same circuit/runner.

    observations: summarize_run result + the associated report path. The old
    observations must precede their original input; otherwise a response to
    an input could be mistaken for a startup marker.
    """
    if (not observations or not marker or not isinstance(marker, bytes) or
            not commands or any(not isinstance(x, str) for x in commands) or
            any(not isinstance(x, (float, int)) or not isfinite(x) or x <= 0
                for x in (margin_s, gap_s, tail_s))):
        raise BaselineError('Explicit marker, measured baselines and positive margins required')
    same = None
    evidence = []
    for item in observations:
        measured = item['measured']
        report = json.loads(Path(item['report_path']).read_text())
        identity = (measured['runner_sha256'], measured['circuit_sha256'],
                    measured['original_sha256'])
        if same is None:
            same = identity
        if (identity != same or measured['equivalence_proven'] is not False or
                measured['status'] not in ('mismatch', 'observations_match') or
                report['runner_binary_sha256'] != identity[0] or
                report['circuit_source_sha256'] != identity[1] or
                measured['schedule']['serial']['terminal_id'] != base['serial']['terminal_id'] or
                measured['schedule']['serial']['baudrate'] != base['serial']['baudrate'] or
                measured['schedule']['channels'] != base['channels'] or
                measured['schedule']['tolerance_s'] != base['tolerance_s']):
            raise BaselineError('Old two-HEX measurements are not attested to one terminal/circuit')
        old_inputs = measured['schedule']['serial']['inputs']
        if not old_inputs:
            raise BaselineError('Old input boundary missing')
        old_first_ps = round(old_inputs[0]['time_s'] * 1_000_000_000_000)
        for side in ('original', 'reconstructed'):
            result = measured['sides'][side]
            rxen = result['rxen0_time_ps']
            raw = bytes.fromhex(report[f'serial_{side}_hex'])
            times = report[f'serial_{side}_time_ps']
            reply = report['runs'][0 if side == 'original' else 1]['response']
            packed = reply.get('serial_tx_time_ps_le64_hex', '')
            actual = (bytes.fromhex(packed) if isinstance(packed, str) else b'')
            decoded = [int.from_bytes(actual[i:i + 8], 'little') for i in range(0, len(actual), 8)]
            if (type(rxen) is not int or rxen < 0 or
                    hashlib.sha256(raw).hexdigest() != result['decoded_tx_sha256'] or
                    len(actual) != 8 * len(raw) or times != decoded or
                    not all(type(t) is int and t >= 0 for t in times) or
                    times != sorted(times)):
                raise BaselineError(f'Missing attested RXEN0 or monotonic TX timestamps: {side}')
            index = raw.find(marker)
            # An info command may print the marker again later; only the
            # first occurrence before any input can be startup evidence.
            if index < 0:
                raise BaselineError(f'Explicit startup marker missing: {side}')
            marker_ps = times[index + len(marker) - 1]
            if max(rxen, marker_ps) >= old_first_ps:
                raise BaselineError(f'Startup evidence is after old input: {side}')
            evidence.append({'candidate_sha256': measured['candidate_sha256'],
                             'side': side, 'rxen0_ps': rxen, 'marker_end_ps': marker_ps})
    threshold = max(max(x['rxen0_ps'], x['marker_end_ps']) for x in evidence)
    first_s = round(threshold / 1_000_000_000_000 + margin_s, 6)
    when = [round(first_s + n * gap_s, 6) for n in range(len(commands))]
    duration = round(when[-1] + tail_s, 6)
    plan = scheduled_commands(base, duration_s=duration, commands=list(zip(when, commands)))
    # Caller must keep the SAME plan for every HEX, then re-attest RX delivery,
    # actual response timestamps and the full VCD (no automatic PASS).
    return plan, {'status': 'diagnostic_only', 'equivalence_proven': False,
                  'threshold_ps': threshold, 'margin_s': margin_s,
                  'first_input_s': first_s, 'evidence': evidence,
                  'scope': 'Measured RXEN0 and explicit TX marker precede inputs; not full firmware readiness'}


def attested_plan(*, runner: Path, circuit: Path, original: Path,
                  comparisons: list[tuple[Path, Path, Path]], base: dict,
                  marker: bytes, margin_s: float, commands: list[str],
                  gap_s: float, tail_s: float) -> tuple[dict, dict]:
    observations = []
    for candidate, scenario, manifest in comparisons:
        measured = summarize_run(runner=runner, circuit=circuit, original=original,
                                 candidate=candidate, scenario=scenario, manifest=manifest)
        meta = json.loads(manifest.read_text())
        observations.append({'measured': measured, 'report_path': meta['report_path']})
    return post_startup_plan(base=base, observations=observations, marker=marker,
                             margin_s=margin_s, commands=commands, gap_s=gap_s, tail_s=tail_s)
