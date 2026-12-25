"""Per-image time windows fail closed on changed I/O boundaries or SHA."""
from copy import deepcopy

from tools.profile_pc_latency_windows import prepare_windows, assess_window_replay


def _fixtures():
    scenario = {'duration_s': .4, 'serial': {'inputs': [
        {'time_s': .1, 'text': 'A\n'}, {'time_s': .2, 'text': 'B\n'}]}}
    original = [{'last_decoded_s': .11, 'last_hardware_udr_read_s': .12, 'gpio_edge_s': .14},
                {'last_decoded_s': .21, 'last_hardware_udr_read_s': .22, 'gpio_edge_s': .24}]
    reconstructed = [{'last_decoded_s': .11, 'last_hardware_udr_read_s': .121, 'gpio_edge_s': .15},
                     {'last_decoded_s': .21, 'last_hardware_udr_read_s': .221, 'gpio_edge_s': .25}]
    bounds = {'status': 'diagnostic_only', 'equivalence_proven': False,
              'original_sha256': 'a' * 64, 'candidate_sha256': 'b' * 64,
              'sides': {'original': original, 'reconstructed': reconstructed}}
    plan, labels = prepare_windows(scenario, bounds)
    window = lambda i: {'index': i, 'total_steps': 3, 'distinct_pcs': 1,
                        'other_steps': 0, 'top_pcs': [{'pc_word': 9, 'steps': 3}]}
    report = {'scenario': plan, 'runs': [
        {'request': {'firmware_sha256': digest}, 'response': {
            'flash_size_words': 8192, 'bounded_pc_time_windows': {
                'requested': plan['pc_time_windows'], 'windows': [window(i) for i in range(4)]}}}
        for digest in ('a' * 64, 'b' * 64)]}
    return scenario, bounds, plan, labels, report


def test_pc_windows_are_image_specific_and_attested_to_replayed_edges():
    _, baseline, plan, labels, report = _fixtures()
    assert plan['pc_time_windows'][0] == {'start_s': .12, 'end_s': .14}
    result = assess_window_replay(baseline, baseline, labels, report, 'a' * 64, 'b' * 64)
    assert result['status'] == 'diagnostic_only'
    assert result['rows'][0]['firmware'] == 'original'
    assert result['rows'][2]['firmware'] == 'reconstructed'
    assert not result['equivalence_proven']
    changed = deepcopy(baseline)
    changed['sides']['reconstructed'][0]['gpio_edge_s'] += .001
    assert assess_window_replay(baseline, changed, labels, report,
                                'a' * 64, 'b' * 64)['status'] == 'not_verified'
    report['runs'][1]['request']['firmware_sha256'] = 'c' * 64
    assert assess_window_replay(baseline, baseline, labels, report,
                                'a' * 64, 'b' * 64)['status'] == 'not_verified'


def test_explicit_top512_replay_keeps_old_top128_mode_unchanged():
    _, baseline, plan, labels, report = _fixtures()
    plan['pc_time_top_limit'] = 512
    ranked = [{'pc_word': pc, 'steps': 1} for pc in range(512)]
    for run in report['runs']:
        for item in run['response']['bounded_pc_time_windows']['windows']:
            item.update(total_steps=512, distinct_pcs=512, other_steps=0,
                        top_pcs=deepcopy(ranked))
        run['response']['bounded_pc_time_windows']['top_limit'] = 512
    result = assess_window_replay(baseline, baseline, labels, report, 'a' * 64, 'b' * 64)
    assert result['status'] == 'diagnostic_only'
    assert result['rows'][2]['total_steps'] == 512
    assert 'top 512' in result['scope']
    report['scenario'].pop('pc_time_top_limit')
    assert assess_window_replay(baseline, baseline, labels, report,
                                'a' * 64, 'b' * 64)['status'] == 'not_verified'


def test_overlap_command_boundary_is_rejected():
    scenario, bounds, _, _, _ = _fixtures()
    bounds['sides']['original'][0]['gpio_edge_s'] = .21
    try:
        prepare_windows(scenario, bounds)
    except ValueError as exc:
        assert 'crosses' in str(exc)
    else:
        raise AssertionError('Cross-command PC histogram should fail closed')
