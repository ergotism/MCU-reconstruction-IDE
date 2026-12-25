"""Only own-image, attested and contiguous time slices reduce PC residual."""
from copy import deepcopy

from tools.subdivide_pc_latency_windows import prepare_slices, assess_slices


def _fixture():
    scenario = {'duration_s': .4, 'serial': {'inputs': [
        {'time_s': .1, 'text': 'A\n'}, {'time_s': .2, 'text': 'B\n'}]}}
    spans = [{'last_decoded_s': .11, 'last_hardware_udr_read_s': .12, 'gpio_edge_s': .14},
             {'last_decoded_s': .21, 'last_hardware_udr_read_s': .22, 'gpio_edge_s': .24}]
    boundaries = {'status': 'diagnostic_only', 'equivalence_proven': False,
                  'original_sha256': 'a' * 64, 'candidate_sha256': 'b' * 64,
                  'sides': {'reconstructed': spans}}
    whole = {'status': 'diagnostic_only', 'equivalence_proven': False,
             'original_sha256': 'a' * 64, 'candidate_sha256': 'b' * 64,
             'rows': [{'firmware': 'reconstructed', 'command_index': i,
                       'start_s': span['last_hardware_udr_read_s'],
                       'end_s': span['gpio_edge_s'],
                       'total_steps': 40, 'other_steps': 10}
                      for i, span in enumerate(spans)]}
    plan, labels = prepare_slices(scenario, boundaries, whole)
    samples = [{'index': i, 'total_steps': 10, 'distinct_pcs': 1, 'other_steps': 0,
                'top_pcs': [{'pc_word': 9, 'steps': 10}]} for i in range(8)]
    report = {'scenario': plan, 'runs': [{}, {'request': {'firmware_sha256': 'b' * 64},
                  'response': {'flash_size_words': 8192, 'bounded_pc_time_windows': {
                      'requested': plan['pc_time_windows'], 'windows': samples}}}]}
    return scenario, boundaries, whole, plan, labels, report


def test_four_contiguous_slices_reduce_residual_only_on_same_candidate():
    _, bounds, whole, plan, labels, report = _fixture()
    assert len(plan['pc_time_windows']) == 8
    assert plan['pc_time_windows'][0] == {'start_s': .12, 'end_s': .125}
    result = assess_slices(whole, bounds, bounds, labels, report)
    assert result['status'] == 'diagnostic_only'
    assert result['summaries'][0]['whole_steps'] == result['summaries'][0]['sliced_steps'] == 40
    assert result['summaries'][0]['whole_other_steps'] == 10
    assert result['summaries'][0]['sliced_other_steps'] == 0
    assert not result['equivalence_proven']
    changed = deepcopy(bounds)
    changed['sides']['reconstructed'][1]['gpio_edge_s'] += .001
    assert assess_slices(whole, bounds, changed, labels, report)['status'] == 'not_verified'
    changed = deepcopy(report)
    changed['runs'][1]['request']['firmware_sha256'] = 'c' * 64
    assert assess_slices(whole, bounds, bounds, labels, changed)['status'] == 'not_verified'
    changed = deepcopy(report)
    changed['runs'][1]['response']['bounded_pc_time_windows']['windows'][1]['other_steps'] = 1
    assert assess_slices(whole, bounds, bounds, labels, changed)['status'] == 'not_verified'


def test_slices_fail_closed_on_missing_whole_coverage_or_changed_identity():
    scenario, bounds, whole, _, _, _ = _fixture()
    changed = deepcopy(whole)
    changed['candidate_sha256'] = 'c' * 64
    try:
        prepare_slices(scenario, bounds, changed)
    except ValueError as exc:
        assert 'attested' in str(exc)
    else:
        raise AssertionError('Different HEX must not be treated as one candidate')
    changed = deepcopy(whole)
    changed['rows'][0]['end_s'] += .001
    try:
        prepare_slices(scenario, bounds, changed)
    except ValueError as exc:
        assert 'bound' in str(exc)
    else:
        raise AssertionError('Changed UART/GPIO window must not be sliced')
