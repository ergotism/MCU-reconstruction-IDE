from copy import deepcopy

from tools.profile_uart_pc_full import assess


def _cases():
    a, b = 'a' * 64, 'b' * 64
    previous, full = [], []
    for side in ('original', 'reconstructed'):
        for i in range(2):
            row = {'firmware': side, 'command_index': i, 'command': ['I6', 'G5'][i],
                   'start_s': .1 + i, 'end_s': .2 + i,
                   'total_steps': 4, 'total_scheduled_cycles': 6, 'distinct_pcs': 3,
                   'other_steps': 1, 'other_scheduled_cycles': 2,
                   'top_pcs': [{'pc_word': 1, 'steps': 2}, {'pc_word': 2, 'steps': 1}],
                   'top_pc_scheduled_cycles': [3, 1]}
            previous.append(row)
            more = deepcopy(row)
            more.update(other_steps=0, other_scheduled_cycles=0)
            more['top_pcs'].append({'pc_word': 3, 'steps': 1})
            more['top_pc_scheduled_cycles'].append(2)
            full.append(more)
    prev = {'status': 'diagnostic_only', 'original_sha256': a,
            'candidate_sha256': b, 'rows': previous}
    later = {**{k: prev[k] for k in ('status', 'original_sha256', 'candidate_sha256')},
             'rows': full}
    return prev, later, a, b


def test_complete_full_window_is_only_coverage_not_io_equivalence():
    prior, full, a, b = _cases()
    result = assess(prior, full, original_sha=a, candidate_sha=b)
    assert result['status'] == 'diagnostic_only'
    assert result['candidate_pc_coverage_complete'] is True
    assert result['equivalence_proven'] is False
    assert result['rows'][2]['top2048_other_scheduled_cycles'] == 2
    assert result['rows'][2]['top16384_other_scheduled_cycles'] == 0


def test_full_window_rejects_prefix_cycle_identity_and_flash_changes():
    previous, full, a, b = _cases()
    for mutation in (
        lambda x, y: y['rows'][2]['top_pc_scheduled_cycles'].__setitem__(0, 4),
        lambda x, y: y['rows'][2]['top_pcs'][0].update(pc_word=99),
        lambda x, y: y['rows'][2].update(total_steps=5),
        lambda x, y: y.update(candidate_sha256='c' * 64),
        lambda x, y: x['rows'][2].update(start_s=0),
    ):
        p, f = deepcopy((previous, full))
        mutation(p, f)
        assert assess(p, f, original_sha=a, candidate_sha=b)['status'] == 'not_verified'
