"""PC attribution comparison never silently reports missing data as zero."""
from copy import deepcopy

from tools.compare_avr_startup_attribution import compare_attributions, write_comparison


def _item(digest, steps, a, b):
    return {'status': 'attributed', 'debug_flash_identical': True,
            'candidate_sha256': digest, 'observed_steps': steps,
            'ranked_pc_steps': steps - 3, 'mapped_cpp_steps': steps - 10,
            'unmapped_steps': 7, 'exact_ir_comment_steps': a + b,
            'top_ir_addresses': [['0374', a], ['0376', b]]}


def test_comparison_reports_only_exact_mapped_top_ir_and_observed_steps(tmp_path):
    product = _item('a' * 64, 100, 30, 20)
    variant = _item('b' * 64, 82, 25, 16)
    result = write_comparison(product, variant, tmp_path / 'summary.json')
    assert result['status'] == 'diagnostic_only'
    assert result['equivalence_proven'] is False
    assert result['step_delta'] == -18
    assert {'ir_address': '0374', 'product_hits': 30, 'variant_hits': 25} in result['shared_top20_exact_ir']
    assert result['coverage']['product']['unmapped_steps'] == 7
    assert (tmp_path / 'summary.json').is_file()


def test_missing_or_forged_attribution_remains_not_verified():
    left, right = _item('a' * 64, 100, 30, 20), _item('b' * 64, 82, 25, 16)
    for change in ({'status': 'unavailable'}, {'debug_flash_identical': False},
                   {'ranked_pc_steps': 120}, {'unmapped_steps': 0},
                   {'exact_ir_comment_steps': 99}):
        invalid = deepcopy(right)
        invalid.update(change)
        assert compare_attributions(left, invalid)['status'] == 'not_verified'
    assert compare_attributions(left, {**right, 'candidate_sha256': left['candidate_sha256']})['status'] == 'not_verified'
    assert compare_attributions(left, {**right, 'top_ir_addresses': [['0374', 80]]})['status'] == 'not_verified'
