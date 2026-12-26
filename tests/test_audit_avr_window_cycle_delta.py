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
    return {'status': 'diagnostic_only', 'rows': rows}


def test_shared_offset_cancels_only_in_selected_cross_hex_differences():
    report = audit(_measured(), f_cpu=16_000_000)
    assert report['status'] == 'differential_accounting_only'
    assert report['equivalence_proven'] is False
    assert report['common_offset_cycles'] == 1320
    assert [r['candidate_minus_reference_scheduled_cycles'] for r in report['differences']] == [92656, 263558]


def test_one_changed_window_cannot_claim_differential_accounting():
    rows = _measured()
    rows['rows'][2]['total_scheduled_cycles'] += 1
    assert audit(rows, f_cpu=16_000_000)['status'] == 'not_verified'
    rows = deepcopy(_measured())
    rows['rows'][3]['firmware'] = 'original'
    assert audit(rows, f_cpu=16_000_000)['status'] == 'not_verified'
    rows = deepcopy(_measured())
    rows['status'] = 'not_verified'
    assert audit(rows, f_cpu=16_000_000)['status'] == 'not_verified'
