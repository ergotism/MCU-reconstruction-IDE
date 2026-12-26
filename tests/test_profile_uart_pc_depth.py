"""Fail-closed checks for the independent top-2048 UART replay."""
import copy

from tools.profile_uart_pc_depth import assess


def _fixture():
    sha_a, sha_b = 'a' * 64, 'b' * 64
    old, deep = [], []
    for side in ('original', 'reconstructed'):
        for i in range(2):
            row = {'firmware': side, 'command_index': i, 'command': ['I6', 'G5 S1000'][i],
                   'start_s': .1 + i, 'end_s': .2 + i, 'total_steps': 20,
                   'distinct_pcs': 3, 'other_steps': 7,
                   'top_pcs': [{'pc_word': 1, 'steps': 8}, {'pc_word': 2, 'steps': 5}]}
            old.append(row)
            deeper = copy.deepcopy(row)
            deeper['other_steps'] = 0
            deeper['top_pcs'].append({'pc_word': 3, 'steps': 7})
            deeper['top_pc_scheduled_cycles'] = [9, 6, 8]
            deeper['total_scheduled_cycles'] = 23
            deeper['other_scheduled_cycles'] = 0
            deep.append(deeper)
    keys = {'status': 'diagnostic_only', 'original_sha256': sha_a,
            'candidate_sha256': sha_b}
    attribution = {'status': 'diagnostic_only', 'candidate_sha256': sha_b,
                   'windows': [{'command_index': i, 'total_steps': 20,
                                'other_steps_not_in_ranked_list': 0,
                                'mapped_cpp_steps': 14, 'top_cpp_lines': [],
                                'scheduled_cycle_associations': {
                                    'ranked_scheduled_cycles': 23,
                                    'mapped_cpp_scheduled_cycles': 16,
                                    'top_cpp_scheduled_cycle_associations': []}}
                               for i in range(2)]}
    return {**keys, 'rows': old}, {**keys, 'rows': deep}, attribution, sha_a, sha_b


def test_depth_replay_retains_exact_identity_and_explicit_zero_residual():
    old, deep, mapped, a, b = _fixture()
    result = assess(old, deep, mapped, original_sha=a, candidate_sha=b)
    assert result['status'] == 'diagnostic_only'
    assert result['equivalence_proven'] is False
    assert result['rows'][2]['top128_other_steps'] == 7
    assert result['rows'][2]['top2048_other_steps'] == 0
    assert result['rows'][2]['mapped_cpp_ranked_steps'] == 14
    assert result['rows'][2]['total_scheduled_cycles'] == 23
    assert result['rows'][2]['mapped_cpp_scheduled_cycles'] == 16


def test_depth_replay_refuses_changed_hex_anchor_steps_pc_and_debug_mapping():
    old, deep, mapped, a, b = _fixture()
    alterations = [
        lambda x, y, z: x.update(candidate_sha256='c' * 64),
        lambda x, y, z: y['rows'][2].update(start_s=.101),
        lambda x, y, z: y['rows'][3].update(total_steps=19),
        lambda x, y, z: y['rows'][2]['top_pcs'][0].update(pc_word=99),
        lambda x, y, z: y['rows'][2].update(other_steps=4),
        lambda x, y, z: y['rows'][2].update(total_scheduled_cycles=22),
        lambda x, y, z: z['windows'][0].update(other_steps_not_in_ranked_list=1),
        lambda x, y, z: z['windows'][0]['scheduled_cycle_associations'].update(ranked_scheduled_cycles=21),
        lambda x, y, z: z.update(status='unavailable'),
    ]
    for mutation in alterations:
        aa, bb, cc = copy.deepcopy((old, deep, mapped))
        mutation(aa, bb, cc)
        assert assess(aa, bb, cc, original_sha=a, candidate_sha=b)['status'] == 'not_verified'
