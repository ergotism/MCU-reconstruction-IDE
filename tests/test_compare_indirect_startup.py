"""Only attested, selected-AVR indirect observations can be compared."""
from copy import deepcopy

from tests.test_simulide_indirect_trace import _reply
from tools.compare_indirect_startup import compare_indirect, write_comparison


def _pair():
    original, candidate = _reply(), _reply()
    for reply, sha in ((original, 'a' * 64), (candidate, 'b' * 64)):
        reply['firmware_sha256'] = sha
        reply['uart_rx_enable_trace']['events'] = [
            {'module': 'USART0', 'enabled': True, 'time_ps': 5000}]
    trace = candidate['indirect_data_pre_rxen_trace']
    trace['events'][0]['address'] = 0x202
    trace['top_pc_addresses'][0]['max_address'] = 0x202
    measured = {'status': 'mismatch', 'equivalence_proven': False,
                'original_sha256': 'a' * 64, 'candidate_sha256': 'b' * 64,
                'runner_sha256': 'c' * 64, 'circuit_sha256': 'd' * 64,
                'schedule': {'duration_s': .1},
                'sides': {'original': {'rxen0_time_ps': 5000},
                          'reconstructed': {'rxen0_time_ps': 5000}}}
    report = {'runner_binary_sha256': 'c' * 64,
              'circuit_source_sha256': 'd' * 64, 'equivalence_proven': False,
              'runner_capabilities': {'indirect_data_pre_rxen_trace': True},
              'runs': [{'response': original}, {'response': candidate}],
              'indirect_data_original': original['indirect_data_pre_rxen_trace'],
              'indirect_data_reconstructed': candidate['indirect_data_pre_rxen_trace']}
    return measured, report


def test_bounded_address_prefix_never_claims_runtime_causality(tmp_path):
    measured, report = _pair()
    result = write_comparison(measured, report, tmp_path / 'diagnostic.json')
    assert result['status'] == 'diagnostic_only' and not result['equivalence_proven']
    assert result['bounded_matching_address_prefix'] == 0
    assert result['first_different_bounded_sample']['original']['address'] == 0x200
    assert result['first_different_bounded_sample']['reconstructed']['address'] == 0x202
    assert result['count_delta'] == 0
    assert (tmp_path / 'diagnostic.json').is_file()


def test_missing_identity_or_rxen_boundaries_fail_closed():
    for edit in (
        lambda m, r: m.update(candidate_sha256=m['original_sha256']),
        lambda m, r: r.update(circuit_source_sha256='bad'),
        lambda m, r: r['runner_capabilities'].update(indirect_data_pre_rxen_trace=False),
        lambda m, r: r['runs'][0]['response']['uart_rx_enable_trace'].update(events=[]),
        lambda m, r: r['runs'][0]['response']['indirect_data_pre_rxen_trace'].update(rxen0_seen=False),
        lambda m, r: r['runs'][1]['response']['indirect_data_pre_rxen_trace']['events'][0].update(opcode_word=0),
    ):
        measured, report = deepcopy(_pair())
        edit(measured, report)
        assert compare_indirect(measured, report)['status'] == 'not_verified'
