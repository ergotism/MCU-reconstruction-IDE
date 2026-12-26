import hashlib
from copy import deepcopy

from tools.select_avr_entry_address_probes import select


SOURCE = '''constexpr uint16_t kRamStart = 0x0200;
constexpr uint16_t kDataSize = 0x0400;
constexpr uint16_t kStackBase = 0x1E00;
constexpr uint16_t kStackSize = 0x0200;
FW_NOINLINE uint8_t mem_read(uint16_t a, uint32_t at) {
}
FW_NOINLINE void mem_write(uint16_t a, uint8_t v, uint32_t at) {
}
'''


def test_exact_source_and_entry_pcs_are_required_for_abi_request(tmp_path):
    source = tmp_path / 'generated.cpp'
    source.write_text(SOURCE)
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    sha = 'a' * 64
    mapping = {'status': 'diagnostic_only', 'debug_flash_identical': True,
               'candidate_sha256': sha, 'source_sha256': digest}
    rows = [{'helper_entry_pc_visits': {'mem_read': {'pc_word': 12},
                                       'mem_write': {'pc_word': 25}}} for _ in range(2)]
    entries = {'status': 'diagnostic_only', 'candidate_sha256': sha, 'rows': rows}
    result = select(source=source, mapping=mapping, entries=entries)
    assert result['status'] == 'diagnostic_only'
    assert result['pc_entry_address_probes'] == [
        {'pc_word': 12, 'ram_start': 512, 'data_end': 1536,
         'stack_start': 7680, 'stack_end': 8192},
        {'pc_word': 25, 'ram_start': 512, 'data_end': 1536,
         'stack_start': 7680, 'stack_end': 8192}]
    for change in (
            lambda m, e: m.update(debug_flash_identical=False),
            lambda m, e: e['rows'][1]['helper_entry_pc_visits']['mem_read'].update(pc_word=13),
            lambda m, e: e.update(candidate_sha256='b' * 64),
    ):
        m, e = deepcopy((mapping, entries))
        change(m, e)
        assert select(source=source, mapping=m, entries=e)['status'] == 'not_verified'
    source.write_text(SOURCE.replace('kDataSize = 0x0400', 'kDataSize = 0x1F00'))
    assert select(source=source, mapping=mapping, entries=entries)['status'] == 'not_verified'
