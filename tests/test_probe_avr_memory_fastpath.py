"""Experiment must preserve memory routing and never overwrite baseline."""
import hashlib
import json
from unittest.mock import patch

import pytest

from core.analysis.ir_cpp_runtime import core_runtime
from tools.probe_avr_memory_fastpath import reordered_source, restore_legacy_source, build


@pytest.mark.parametrize('far', [False, True])
def test_reorder_only_virtual_data_branch_and_preserve_special_registers(far):
    changed = core_runtime('', far, far)
    original = restore_legacy_source(changed)
    assert reordered_source(original) == changed
    assert changed != original
    assert changed.count('g_data[a - kRamStart] = v;') == 1
    for special in ('a == 0x5D', 'a == 0x5E', 'a == 0x5F',
                    'a < kRamStart', 'a - kStackBase', 'trap(at)'):
        assert original.count(special) == changed.count(special)
    if far:
        assert 'else if (a == 0x5B) g_rampz = v;' in changed
        assert 'else if (a == 0x5C) g_eind = v;' in changed
    with pytest.raises(ValueError):
        reordered_source(changed)


@pytest.mark.parametrize('ram_start,data_size,stack_base,stack_size', [
    (0x100, 1024, 0x800, 256), (0x200, 4096, 0x1e00, 1024),
])
def test_address_partition_same_for_all_16bit_avr_addresses(ram_start, data_size, stack_base, stack_size):
    def route(a, fast):
        if fast and a >= ram_start and a - ram_start < data_size:
            return 'data'
        if a < 0x20:
            return 'register'
        if a in (0x5b, 0x5c, 0x5d, 0x5e, 0x5f):
            return f'special_{a:02x}'
        if a < ram_start:
            return 'io'
        if not fast and a - ram_start < data_size:
            return 'data'
        if (a - stack_base) % 65536 < stack_size:
            return 'stack'
        return 'trap'
    assert all(route(a, False) == route(a, True) for a in range(65536))


def test_baseline_must_match_frozen_candidate_before_compile(tmp_path):
    source = tmp_path / 'generated.cpp'
    source.write_text(restore_legacy_source(core_runtime('', True, True)))
    baseline, frozen = tmp_path / 'baseline.hex', tmp_path / 'frozen.hex'
    baseline.write_text('a')
    frozen.write_text('b')
    with patch('tools.probe_avr_memory_fastpath.CppCompiler') as compiler:
        report = build(source, baseline, frozen, tmp_path / 'out')
    assert report['status'] == 'not_verified'
    assert 'does not match' in report['reason']
    compiler.assert_not_called()


def test_retained_experiment_source_is_bound_to_compiled_hex(tmp_path):
    source = tmp_path / 'product.cpp'
    source.write_text('valid original source')
    baseline = tmp_path / 'product.hex'
    baseline.write_bytes(b'old hex')
    output = tmp_path / 'probe'

    def compiled(code, path, **kwargs):
        assert code == 'valid transformed source'
        assert kwargs['mcu_type'] == 'atmega2560'
        path.write_bytes(b'new hex')
        return {'success': True}

    with patch('tools.probe_avr_memory_fastpath.CppCompiler') as compiler:
        compiler.return_value.compile_cpp.side_effect = compiled
        report = build(source, baseline, baseline, output,
                       transform=lambda _: 'valid transformed source', retain_source=True)
    assert report['status'] == 'built_unverified'
    assert baseline.read_bytes() == b'old hex'
    assert (output / 'generated.cpp').read_text() == 'valid transformed source'
    identity = json.loads((output / 'source_identity.json').read_text())
    assert identity['candidate_sha256'] == hashlib.sha256(b'new hex').hexdigest()
    assert identity['generated_sha256'] == hashlib.sha256(b'valid transformed source').hexdigest()
    assert report['generated_sha256'] == identity['generated_sha256']
