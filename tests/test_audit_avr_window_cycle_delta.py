from copy import deepcopy

from tools.audit_avr_window_cycle_delta import audit


def _measured():
    rows = []
    for side, widths in (('original', [0.0002663125, 0.000873125]),
                         ('reconstructed', [0.0060573125, 0.0173455])):
        for i, duration in enumerate(widths):
            nominal = round(duration * 16_000_000)
            start = 0.1 + i * 0.2
            rows.append({'firmware': side, 'command_index': i, 'command': ['I6', 'G5'][i],
                         'start_s': start, 'end_s': start + duration,
                         'total_scheduled_cycles': nominal + 1320})
    return {'status': 'diagnostic_only', 'rows': rows,
            'base_scenario_sha256': 'a' * 64,
            'selected_serial_inputs': [{'time_s': .1, 'text': 'I6\n'},
                                       {'time_s': .3, 'text': 'G5 S1000\n'}]}


def test_shared_offset_cancels_only_in_selected_cross_hex_differences():
    report = audit(_measured(), f_cpu=16_000_000)
    assert report['status'] == 'differential_accounting_only'
    assert report['equivalence_proven'] is False
    assert report['common_offset_cycles'] == 1320
    assert report['base_scenario_sha256'] == 'a' * 64
    assert [r['candidate_minus_reference_scheduled_cycles'] for r in report['differences']] == [92656, 263558]


def test_one_cycle_rounding_is_recorded_but_not_exact_common_offset():
    data = _measured()
    data['rows'][2]['total_scheduled_cycles'] += 1
    finding = audit(data, f_cpu=16_000_000)
    assert finding['status'] == 'differential_accounting_rounded'
    assert finding['common_offset_cycles'] is None
    assert finding['offsets_cycles'] == [1320, 1320, 1321, 1320]


def test_one_changed_window_cannot_claim_differential_accounting():
    rows = _measured()
    rows['rows'][2]['total_scheduled_cycles'] += 3
    assert audit(rows, f_cpu=16_000_000)['status'] == 'not_verified'
    rows = deepcopy(_measured())
    rows['rows'][3]['firmware'] = 'original'
    assert audit(rows, f_cpu=16_000_000)['status'] == 'not_verified'
    rows = deepcopy(_measured())
    del rows['base_scenario_sha256']
    assert audit(rows, f_cpu=16_000_000)['status'] == 'not_verified'
    rows = deepcopy(_measured())
    rows['status'] = 'not_verified'
    assert audit(rows, f_cpu=16_000_000)['status'] == 'not_verified'
