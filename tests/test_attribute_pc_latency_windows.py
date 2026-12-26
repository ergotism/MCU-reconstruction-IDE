"""Only byte-identical candidate Flash permits diagnostic DWARF associations."""
from types import SimpleNamespace

from tools import attribute_pc_latency_windows as mod


def _inputs(tmp_path):
    candidate = tmp_path / 'candidate.hex'
    candidate.write_text(':0100000000FF\n:00000001FF\n')
    source = tmp_path / 'generated.cpp'
    source.write_text('void f() {\n  do_it(); // 0374: ld r0, X\n}\n')
    import hashlib
    digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
    windows = {'status': 'diagnostic_only', 'candidate_sha256': digest,
               'rows': [{'firmware': 'reconstructed', 'command_index': 0,
                         'total_steps': 12, 'other_steps': 2,
                         'top_pcs': [{'pc_word': 4, 'steps': 10}]}]}
    return candidate, source, windows


def test_additional_pc_ranks_get_separate_exact_flash_line_associations(tmp_path, monkeypatch):
    candidate, source, windows = _inputs(tmp_path)
    windows['rows'][0]['top_pcs'] = [{'pc_word': pc, 'steps': 1} for pc in range(129)]
    windows['rows'][0]['total_steps'] = 131
    monkeypatch.setattr(mod, 'identical_flash', lambda a, b: True)
    def fake(args, **_):
        if args[0] == 'avr-addr2line':
            return SimpleNamespace(stdout=(f'f\n{source}:2\n' * (len(args) - 5)))
        return SimpleNamespace(stdout='')
    monkeypatch.setattr(mod.subprocess, 'run', fake)
    result = mod.attribute_window_lines(candidate, source, windows, tmp_path / 'extended')
    assert result['status'] == 'diagnostic_only'
    assert result['windows'][0]['rank_129_512']['ranked_pc_steps'] == 1
    assert result['windows'][0]['rank_129_512']['mapped_cpp_steps'] == 1
    assert result['windows'][0]['rank_129_512']['top_ir_addresses'] == [('0374', 1)]
    assert result['windows'][0]['other_steps_not_in_top_128'] is None
    assert result['windows'][0]['other_steps_not_in_ranked_list'] == 2



def test_large_exact_flash_pc_mapping_is_batched_and_bounded(tmp_path, monkeypatch):
    candidate, source, windows = _inputs(tmp_path)
    row = windows['rows'][0]
    row['top_pcs'] = [{'pc_word': i, 'steps': 1} for i in range(1025)]
    row.update(total_steps=1025, other_steps=0,
               top_pc_scheduled_cycles=[2] * 1025,
               total_scheduled_cycles=2050, other_scheduled_cycles=0)
    monkeypatch.setattr(mod, 'identical_flash', lambda a, b: True)
    calls = []
    def fake(args, **_):
        if args[0] == 'avr-addr2line':
            calls.append(len(args) - 5)
            return SimpleNamespace(stdout=(f'f\n{source}:2\n' * (len(args) - 5)))
        return SimpleNamespace(stdout='')
    monkeypatch.setattr(mod.subprocess, 'run', fake)
    mapped = mod.attribute_window_lines(candidate, source, windows, tmp_path / 'batched',
                                        max_pcs=32768)
    assert mapped['status'] == 'diagnostic_only'
    assert calls == [1024, 1]
    assert mapped['windows'][0]['scheduled_cycle_associations']['mapped_cpp_scheduled_cycles'] == 2050
    assert mapped['windows'][0]['scheduled_cycle_associations'][
        'function_scheduled_cycle_associations'] == [['f', 2050]]
    assert mod.attribute_window_lines(candidate, source, windows, tmp_path / 'invalid',
                                      max_pcs=32769)['status'] == 'unavailable'


def test_bounded_scheduled_cycles_associate_only_with_exact_debug_flash(tmp_path, monkeypatch):
    candidate, source, windows = _inputs(tmp_path)
    row = windows['rows'][0]
    row.update(total_scheduled_cycles=17, top_pc_scheduled_cycles=[15],
               other_scheduled_cycles=2)
    monkeypatch.setattr(mod, 'identical_flash', lambda a, b: True)
    def fake(args, **_):
        if args[0] == 'avr-addr2line':
            return SimpleNamespace(stdout=f'f\n{source}:2\n')
        return SimpleNamespace(stdout='')
    monkeypatch.setattr(mod.subprocess, 'run', fake)
    result = mod.attribute_window_lines(candidate, source, windows, tmp_path / 'cycles')
    assert result['status'] == 'diagnostic_only'
    assoc = result['windows'][0]['scheduled_cycle_associations']
    assert assoc['ranked_scheduled_cycles'] == 15
    assert assoc['mapped_cpp_scheduled_cycles'] == 15
    assert assoc['top_cpp_scheduled_cycle_associations'][0][1] == 15
    row['total_scheduled_cycles'] = 15
    assert mod.attribute_window_lines(candidate, source, windows, tmp_path / 'invalid')['status'] == 'unavailable'


def test_deeper_ranks_are_separate_and_require_exact_flash(tmp_path, monkeypatch):
    candidate, source, windows = _inputs(tmp_path)
    windows['rows'][0]['top_pcs'] = [{'pc_word': pc, 'steps': 1} for pc in range(513)]
    windows['rows'][0]['total_steps'] = 515
    monkeypatch.setattr(mod, 'identical_flash', lambda a, b: True)
    def fake(args, **_):
        if args[0] == 'avr-addr2line':
            return SimpleNamespace(stdout=(f'f\n{source}:2\n' * (len(args) - 5)))
        return SimpleNamespace(stdout='')
    monkeypatch.setattr(mod.subprocess, 'run', fake)
    result = mod.attribute_window_lines(candidate, source, windows, tmp_path / 'deep')
    assert result['status'] == 'diagnostic_only'
    assert result['windows'][0]['rank_129_512']['ranked_pc_steps'] == 384
    assert result['windows'][0]['rank_513_2048']['ranked_pc_steps'] == 1
    assert result['windows'][0]['rank_513_2048']['mapped_cpp_steps'] == 1
    monkeypatch.setattr(mod, 'identical_flash', lambda a, b: False)
    assert mod.attribute_window_lines(candidate, source, windows, tmp_path / 'refuse')['status'] == 'unavailable'


def test_exact_debug_flash_and_dwarf_are_required(tmp_path, monkeypatch):
    candidate, source, windows = _inputs(tmp_path)
    monkeypatch.setattr(mod, 'identical_flash', lambda a, b: True)
    def fake(args, **_):
        if args[0] == 'avr-addr2line':
            return SimpleNamespace(stdout=f'f\n{source}:2\n')
        return SimpleNamespace(stdout='')
    monkeypatch.setattr(mod.subprocess, 'run', fake)
    result = mod.attribute_window_lines(candidate, source, windows, tmp_path / 'out')
    assert result['status'] == 'diagnostic_only'
    assert result['windows'][0]['top_ir_addresses'] == [('0374', 10)]
    assert result['windows'][0]['other_steps_not_in_top_128'] == 2
    monkeypatch.setattr(mod, 'identical_flash', lambda a, b: False)
    refused = mod.attribute_window_lines(candidate, source, windows, tmp_path / 'other')
    assert refused['status'] == 'unavailable'
    assert 'differs' in refused['reason']
    windows['candidate_sha256'] = '0' * 64
    assert mod.attribute_window_lines(candidate, source, windows, tmp_path / 'wrong')['status'] == 'unavailable'
