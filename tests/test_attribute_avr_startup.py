"""A sidecar debug build may be used only after exact Flash attestation."""
import json
from types import SimpleNamespace
from unittest.mock import patch

from tools.attribute_avr_startup import attribute_lines, diagnose, identical_flash, ir_source_context


def test_canonical_hex_not_text_or_record_encoding(tmp_path):
    # Type 02 segment 0x1000 is physical byte address 0x10000.
    left, right = tmp_path / 'a.hex', tmp_path / 'b.hex'
    left.write_text(':020000021000EC\n:020000000E945C\n:00000001FF\n')
    right.write_text(':020000040001F9\n:020000000E945C\n:00000001FF\n')
    assert identical_flash(left, right)
    right.write_text(':020000040001F9\n:020000000F945B\n:00000001FF\n')
    assert not identical_flash(left, right)


def test_only_exact_cpp_line_with_ir_comment_maps_original_address():
    ranked = [{'pc_word': 3, 'steps': 9}, {'pc_word': 4, 'steps': 7},
              {'pc_word': 5, 'steps': 5}, {'pc_word': 6, 'steps': 2}]
    source = 'int main() {\n  fw::mem_write(1,2,3); // 01A0: sts 0x100, r3\n  fw::mem_read(4);\n}\n'
    result = attribute_lines(ranked, ['/tmp/generated.cpp:2', '/tmp/generated.cpp:3',
                                      '??:0', '/tmp/unrelated.cpp:2'], source)
    assert result['ranked_pc_steps'] == 23
    assert result['mapped_cpp_steps'] == 16
    assert result['exact_ir_comment_steps'] == 9
    assert result['top_ir_addresses'] == [('01A0', 9)]
    assert result['unmapped_steps'] == 7


def test_ir_context_is_bounded_and_only_exact_comment_matches():
    source = ('L_0374:\n  fw_lpm(0x0374); // 0374: elpm r0, Z+\n'
              '  mem_write(0x0376); // 0376: st X+, r0\n  goto L_0374;\n')
    contexts = ir_source_context(source, ['0374', '0376', '037C'])
    assert [x['occurrences'] for x in contexts] == [1, 1, 0]
    assert 'elpm r0' in contexts[0]['contexts'][0]['lines'][1]
    assert contexts[2]['contexts'] == []


def test_guarded_line_hits_are_only_bounded_dwarf_associations():
    source = ('  { const uint32_t block_z = far_z(); // guarded IR copy block\n'
              '    r[24] = pgm_read_byte_far(flash_0000 + block_z);\n'
              '    g_data[block_x - kRamStart] = r[24];\n'
              '    r[24] = fw_lpm(p, 0x0010); } // 0010: elpm\n'
              '    mem_write(p, r[24], 0x0012); } // 0012: st X+\n'
              '  }\n'
              '  g_data[block_x - kRamStart] = 99;\n')
    ranked = [{'pc_word': i, 'steps': i} for i in range(1, 8)]
    locations = [f'/tmp/generated.cpp:{i}' for i in range(1, 8)]
    result = attribute_lines(ranked, locations, source)
    assert result['guarded_block_line_hits'] == {
        'guard': 1, 'direct_flash': 2, 'direct_store': 3,
        'fallback_flash': 4, 'fallback_store': 5}
    assert result['mapped_cpp_steps'] == 28


def test_debug_identity_allows_only_exact_ir_line(tmp_path):
    candidate = tmp_path / 'candidate.hex'
    candidate.write_text(':0100000000FF\n:00000001FF\n')
    generated = tmp_path / 'generated.cpp'
    generated.write_text('int main() {\n  call(); // 0374: elpm r0, Z+\n}\n')
    import hashlib
    symbols = tmp_path / 'symbols.json'
    symbols.write_text(json.dumps({'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest()}))
    comparison = tmp_path / 'comparison.json'
    comparison.write_text(json.dumps({'uart_rx_enable_reconstructed': {
        'pre_rxen_ranked_pcs': [{'pc_word': 1, 'steps': 2}],
        'steps_before_first_usart0_enable': 2}}))

    def fake_run(argv, **kwargs):
        if argv[0] == 'avr-g++':
            (tmp_path / 'out/debug.elf').write_bytes(b'fake-elf')
        if argv[0] == 'avr-objcopy':
            (tmp_path / 'out/debug.hex').write_text(candidate.read_text())
        return SimpleNamespace(stdout='main\n/tmp/generated.cpp:2\n' if argv[0] == 'avr-addr2line' else '')

    with patch('tools.attribute_avr_startup.subprocess.run', side_effect=fake_run) as run:
        result = diagnose(candidate, generated, symbols, comparison, tmp_path / 'out')
    assert result['status'] == 'attributed'
    assert result['debug_flash_identical'] is True
    assert result['top_ir_addresses'] == [('0374', 2)]
    assert run.call_count == 3


def test_changed_experiment_source_never_runs_debug_compiler(tmp_path):
    import hashlib
    candidate = tmp_path / 'candidate.hex'
    candidate.write_text(':0100000000FF\n:00000001FF\n')
    generated = tmp_path / 'generated.cpp'
    generated.write_text('changed source')
    identity = tmp_path / 'source_identity.json'
    identity.write_text(json.dumps({
        'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
        'generated_sha256': hashlib.sha256(b'original source').hexdigest()}))
    report = tmp_path / 'report.json'
    report.write_text('{}')
    with patch('tools.attribute_avr_startup.subprocess.run') as run:
        result = diagnose(candidate, generated, identity, report, tmp_path / 'out')
    assert result['status'] == 'unavailable'
    assert 'source differs' in result['reason']
    run.assert_not_called()


def test_different_debug_flash_never_invokes_addr2line(tmp_path):
    candidate = tmp_path / 'candidate.hex'
    candidate.write_text(':0100000000FF\n:00000001FF\n')
    generated = tmp_path / 'generated.cpp'
    generated.write_text('int main() {}\n')
    import hashlib
    symbols = tmp_path / 'symbols.json'
    symbols.write_text(json.dumps({'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest()}))
    comparison = tmp_path / 'comparison.json'
    comparison.write_text(json.dumps({'uart_rx_enable_reconstructed': {
        'pre_rxen_ranked_pcs': [{'pc_word': 1, 'steps': 2}],
        'steps_before_first_usart0_enable': 2}}))
    with (patch('tools.attribute_avr_startup.subprocess.run', return_value=SimpleNamespace(stdout='')) as run,
          patch('tools.attribute_avr_startup.identical_flash', return_value=False)):
        result = diagnose(candidate, generated, symbols, comparison, tmp_path / 'out')
    assert result['status'] == 'unavailable'
    assert 'different Flash' in result['reason']
    assert run.call_count == 2  # compiler + objcopy, never addr2line
