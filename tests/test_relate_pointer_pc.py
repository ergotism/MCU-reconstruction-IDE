"""PC associations require byte-identical debug Flash and exact IR comments."""
from copy import deepcopy

from tools.relate_pointer_pc import relate_pointer_pcs, write_relation


SHA = 'a' * 64
SITE = {'pc': '0x0080', 'function': 'reset_handler', 'register_writers': {
    'r26': {'pcs': ['0x007A', '0x0080'], 'unknown_entry_or_call': False, 'over_limit': False}},
    'status': 'writer-sites-only'}


def _inputs():
    return ({'status': 'attributed', 'debug_flash_identical': True,
             'candidate_sha256': SHA, 'top_ir_addresses': [['0080', 9], ['0082', 3]],
             'exact_ir_comment_steps': 18, 'ranked_pc_steps': 25,
             'observed_steps': 30, 'mapped_cpp_steps': 18, 'unmapped_steps': 7},
            {'candidate_sha256': SHA, 'original_sha256': 'c' * 64,
             'pointer_sites': [SITE]},
            {'candidate_sha256': SHA, 'input_sha256': 'c' * 64})


def test_exact_top_ir_pc_join_does_not_infer_dynamic_address_or_execution(tmp_path):
    result = write_relation(*_inputs(), tmp_path / 'association.json')
    assert result['status'] == 'diagnostic_only' and result['equivalence_proven'] is False
    assert result['associated_ranked_steps'] == 9
    assert result['ranked_pc_steps'] == 25
    assert result['top_ir_pointer_associations'][0]['possible_writer_sites'] == [SITE]
    assert all('address' not in site for site in
               result['top_ir_pointer_associations'][0]['possible_writer_sites'])
    assert (tmp_path / 'association.json').is_file()
    no_match, candidate, product = _inputs()
    no_match['top_ir_addresses'] = [['0082', 3]]
    assert relate_pointer_pcs(no_match, candidate, product)['associated_ranked_steps'] == 0
    # This is not a negative execution observation: the list is top-20 only.


def test_flash_or_ranking_mismatch_never_becomes_a_diagnostic():
    for mutation in (
        lambda a, c, p: a.update(debug_flash_identical=False),
        lambda a, c, p: c.update(candidate_sha256='b' * 64),
        lambda a, c, p: p.update(candidate_sha256='b' * 64),
        lambda a, c, p: p.update(input_sha256='b' * 64),
        lambda a, c, p: a.update(top_ir_addresses=[['0080', 30]]),
        lambda a, c, p: a.update(mapped_cpp_steps=0),
        lambda a, c, p: a.update(top_ir_addresses=[['bad', 9]]),
        lambda a, c, p: a.update(top_ir_addresses=[['0080', 9], ['0080', 3]]),
        lambda a, c, p: c.update(pointer_sites=[{'pc': '0080'}]),
    ):
        args = deepcopy(_inputs())
        mutation(*args)
        assert relate_pointer_pcs(*args)['status'] == 'not_verified'
