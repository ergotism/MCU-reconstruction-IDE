"""Check differential scheduled-cycle accounting against selected simulated-time windows.

A shared offset can cancel between images; this never licenses attributing the
remaining cycles to C++ lines or claiming physical AVR timing calibration.
"""
from __future__ import annotations

import json
import math
import re
from pathlib import Path


def audit(summary: dict, *, f_cpu: int) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False,
              'f_cpu_hz': f_cpu}
    try:
        rows = summary['rows']
        scenario_sha = summary.get('base_scenario_sha256')
        schedule = summary.get('selected_serial_inputs')
        if (not isinstance(scenario_sha, str) or not re.fullmatch(r'[0-9a-f]{64}', scenario_sha) or
                not isinstance(schedule, list) or len(schedule) != 2 or
                any(not isinstance(item, dict) or set(item) != {'time_s', 'text'} or
                    type(item['time_s']) not in (int, float) or not math.isfinite(item['time_s']) or
                    not isinstance(item['text'], str) or not item['text']
                    for item in schedule)):
            raise ValueError('Exact PC replay scenario identity and command schedule required')
        result['base_scenario_sha256'] = scenario_sha
        result['selected_serial_inputs'] = schedule
        if (summary['status'] != 'diagnostic_only' or type(f_cpu) is not int or
                not 0 < f_cpu < 100_000_000 or len(rows) != 4 or
                [r['firmware'] for r in rows] != ['original'] * 2 + ['reconstructed'] * 2 or
                [r['command_index'] for r in rows] != [0, 1, 0, 1]):
            raise ValueError('Expected two attested own-HEX command windows per side')
        offsets, observations = [], []
        for row in rows:
            start_ps = round(row['start_s'] * 1e12)
            end_ps = round(row['end_s'] * 1e12)
            cycles = row['total_scheduled_cycles']
            if (type(cycles) is not int or type(start_ps) is not int or type(end_ps) is not int or
                    not 0 < start_ps < end_ps or not 0 < cycles < 2**53 or
                    abs(start_ps * 1e-12 - row['start_s']) > 1e-12 or
                    abs(end_ps * 1e-12 - row['end_s']) > 1e-12):
                raise ValueError('Invalid scheduled cycles or simulated-time boundaries')
            expected = (end_ps - start_ps) * f_cpu / 1e12
            if not math.isfinite(expected):
                raise ValueError('Window cannot be resolved at selected CPU clock')
            offset = cycles - round(expected)
            offsets.append(offset)
            observations.append({'firmware': row['firmware'], 'command': row['command'],
                                 'duration_ps': end_ps - start_ps,
                                 'total_scheduled_cycles': cycles,
                                 'nominal_duration_cycles': round(expected),
                                 'nominal_fractional_cycles': round(expected - round(expected), 6),
                                 'scheduled_minus_nominal_cycles': offset})
        diffs = [{'command': observations[i]['command'],
                  'candidate_minus_reference_scheduled_cycles':
                      observations[i + 2]['total_scheduled_cycles'] - observations[i]['total_scheduled_cycles'],
                  'candidate_minus_reference_nominal_duration_cycles':
                      observations[i + 2]['nominal_duration_cycles'] - observations[i]['nominal_duration_cycles']}
                 for i in (0, 1)]
        result.update(observations=observations, differences=diffs,
                      scope='Selected simulated-time UDR-to-TX windows and SR2 scheduled cycles only; '
                            'a common offset cancels in cross-image deltas but is NOT a calibrated '
                            'physical CPU cycle/time mapping or an exclusive function cost.')
        result['offsets_cycles'] = offsets
        if len(set(offsets)) == 1 and all(
                d['candidate_minus_reference_scheduled_cycles'] ==
                d['candidate_minus_reference_nominal_duration_cycles'] for d in diffs):
            result.update(status='differential_accounting_only', common_offset_cycles=offsets[0])
        elif (max(offsets) - min(offsets) <= 1 and all(
                abs(d['candidate_minus_reference_scheduled_cycles'] -
                    d['candidate_minus_reference_nominal_duration_cycles']) <= 1
                for d in diffs)):
            result.update(status='differential_accounting_rounded',
                          common_offset_cycles=None,
                          reason='Nominal time endpoints have fractional CPU cycles; ±1-cycle rounding')
        else:
            result['reason'] = 'Scheduled-cycle/time offsets are inconsistent; do not infer differential calibration'
    except (KeyError, TypeError, ValueError, IndexError, OverflowError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:400]
    return result


def write_audit(summary: Path, output: Path, *, f_cpu: int) -> dict:
    finding = audit(json.loads(summary.read_text()), f_cpu=f_cpu)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(finding, indent=2) + '\n')
    return finding
