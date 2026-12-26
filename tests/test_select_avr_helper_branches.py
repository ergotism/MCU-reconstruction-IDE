from copy import deepcopy
from types import SimpleNamespace

from intelhex import IntelHex

from tools import select_avr_helper_branches as mod


def _inputs(tmp_path):
    image = IntelHex()
    for pc in (16, 17, 32, 33):
        opcode = 0xF409 if pc in (17, 33) else 0x0000
        image[2 * pc], image[2 * pc + 1] = opcode & 255, opcode >> 8
    candidate = tmp_path / 'candidate.hex'
    image.write_hex_file(str(candidate))
    debug = tmp_path / 'debug.elf'
    debug.write_bytes(b'debug')
    import hashlib
    digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
    common = {'status': 'diagnostic_only', 'candidate_sha256': digest}
    rows = [{'top_pcs': [{'pc_word': pc, 'steps': 1} for pc in (16, 17, 32, 33)]}
            for _ in range(4)]
    entries = {'rows': [{'helper_entry_pc_visits': {
        'mem_read': {'pc_word': 16}, 'mem_write': {'pc_word': 32}}} for _ in range(2)]}
    return dict(candidate=candidate, debug_elf=debug,
                mapping={**common, 'debug_flash_identical': True},
                windows={**common, 'rows': rows},
                summary={**common, 'candidate_pc_coverage_complete': True},
                entries={**common, **entries})


def test_selects_only_executed_nonzero_offset_branch_in_exact_helper_bounds(tmp_path, monkeypatch):
    args = _inputs(tmp_path)
    text = '00000020 00000008 t fw::mem_read(unsigned int, unsigned long)\n' \
           '00000040 00000008 t fw::mem_write(unsigned int, unsigned char, unsigned long)\n'
    def fake(args, **_):
        return SimpleNamespace(stdout=(text if args[0] == 'avr-nm' else
            'fw::mem_read(unsigned int, unsigned long)\ngenerated.cpp:59\n'
            'fw::mem_write(unsigned int, unsigned char, unsigned long)\ngenerated.cpp:72\n'))
    monkeypatch.setattr(mod.subprocess, 'run', fake)
    result = mod.select(**args)
    assert result['status'] == 'diagnostic_only'
    assert result['pc_time_branch_words'] == [17, 33]
    assert all(x['opcode_word'] == 0xF409 for x in result['branches'])
    assert [x['cpp_line'] for x in result['branches']] == [59, 72]
    for mutation in (
            lambda a: a['mapping'].update(debug_flash_identical=False),
            lambda a: a['summary'].update(candidate_pc_coverage_complete=False),
            lambda a: a['entries']['rows'][0]['helper_entry_pc_visits']['mem_read'].update(pc_word=1),
            lambda a: a['windows']['rows'][2]['top_pcs'].clear(),
    ):
        changed = deepcopy(args)
        mutation(changed)
        # The final case still has observed PCs in the other selected window.
        if not changed['windows']['rows'][2]['top_pcs']:
            changed['windows']['rows'][3]['top_pcs'].clear()
        assert mod.select(**changed)['status'] == 'not_verified'
    monkeypatch.setattr(mod.subprocess, 'run', lambda *_, **__: SimpleNamespace(stdout=text + text.splitlines()[0] + '\n'))
    assert mod.select(**args)['status'] == 'not_verified'
