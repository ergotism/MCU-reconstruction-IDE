"""Fail-closed feasibility measurements for test-only AVR copy-before-UART fixtures.

Adjacent differences are observations from *different binaries*, not the
cycle cost of an instruction or a proof of feasibility on arbitrary firmware.
Never convert a UART-byte match into firmware equivalence.
"""
from __future__ import annotations

import json
from pathlib import Path


class ScaleUnavailable(ValueError):
    pass


def analyze(samples: list[tuple[int, dict]]) -> dict:
    if len(samples) < 2 or [n for n, _ in samples] != sorted({n for n, _ in samples}):
        raise ScaleUnavailable('At least two strictly increasing, distinct fixture sizes required')
    rows = []
    common = None
    for size, entry in samples:
        if (type(size) is not int or size <= 0 or entry.get('status') not in
                ('mismatch', 'observations_match') or entry.get('equivalence_proven') is not False):
            raise ScaleUnavailable(f'{size}: no attested two-HEX observation')
        provenance = (entry.get('runner_sha256'), entry.get('circuit_sha256'),
                      entry.get('scenario_sha256'))
        if any(not isinstance(v, str) or not v for v in provenance):
            raise ScaleUnavailable(f'{size}: missing runner/circuit/scenario identity')
        if common is None:
            common = provenance
        elif common != provenance:
            raise ScaleUnavailable(f'{size}: runner, circuit or scenario changed')
        if (entry.get('candidate_sha256') == entry.get('original_sha256') or
                not entry.get('candidate_sha256') or not entry.get('original_sha256') or
                type(entry.get('mismatch_count')) is not int or
                type(entry.get('vcd_mismatch_count')) is not int):
            raise ScaleUnavailable(f'{size}: two distinct, counted HEX images required')
        sides = entry.get('sides', {})
        metrics = {}
        for name in ('original', 'reconstructed'):
            side = sides.get(name, {})
            rxen = side.get('rxen0_time_ps')
            steps = side.get('steps_before_rxen0')
            if (type(rxen) is not int or rxen < 0 or type(steps) is not int or steps < 0 or
                    side.get('input_at_decoder') is not True or
                    side.get('physical_sp_outside_sram_count') != 0):
                raise ScaleUnavailable(f'{size}: {name} RXEN0/RX delivery not attested')
            metrics[name] = (rxen, steps)
        rows.append({'copy_bytes': size,
                     'original_sha256': entry['original_sha256'],
                     'candidate_sha256': entry['candidate_sha256'],
                     'original_rxen_ps': metrics['original'][0],
                     'candidate_rxen_ps': metrics['reconstructed'][0],
                     'original_steps_before_rxen': metrics['original'][1],
                     'candidate_steps_before_rxen': metrics['reconstructed'][1],
                     'startup_gap_ps': metrics['reconstructed'][0] - metrics['original'][0],
                     'uart_bytes_matched': entry['uart_text_matched'],
                     'vcd_mismatches': entry['vcd_mismatch_count'],
                     'total_mismatches': entry['mismatch_count']})
    if len({x['original_sha256'] for x in rows}) != len(rows) or len({x['candidate_sha256'] for x in rows}) != len(rows):
        raise ScaleUnavailable('Fixture sizes did not produce distinct HEX images')
    increments = []
    for before, after in zip(rows, rows[1:]):
        delta = after['copy_bytes'] - before['copy_bytes']
        increments.append({
            'from_bytes': before['copy_bytes'], 'to_bytes': after['copy_bytes'],
            'original_rxen_ps_per_extra_byte':
                (after['original_rxen_ps'] - before['original_rxen_ps']) / delta,
            'candidate_rxen_ps_per_extra_byte':
                (after['candidate_rxen_ps'] - before['candidate_rxen_ps']) / delta,
            'original_steps_per_extra_byte':
                (after['original_steps_before_rxen'] - before['original_steps_before_rxen']) / delta,
            'candidate_steps_per_extra_byte':
                (after['candidate_steps_before_rxen'] - before['candidate_steps_before_rxen']) / delta,
        })
    return {'status': 'diagnostic_only', 'equivalence_proven': False,
            'same_runner_circuit_scenario': True, 'measurements': rows,
            'adjacent_observed_differences': increments,
            'scope': 'Three test-only programs with different COPY_BYTES; differences include changed compiler output and startup. No per-instruction time, no universal firmware proof.'}


def write_analysis(samples: list[tuple[int, dict]], path: Path) -> dict:
    try:
        result = analyze(samples)
    except (ScaleUnavailable, KeyError, TypeError, ValueError) as exc:
        result = {'status': 'not_verified', 'equivalence_proven': False,
                  'reason': f'{type(exc).__name__}: {exc}'[:500]}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    return result
