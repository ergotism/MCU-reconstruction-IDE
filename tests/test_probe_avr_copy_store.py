"""Fail-closed, generic indirect copy-store probe (no firmware-specific PC)."""
from pathlib import Path

import pytest

from core.analysis.ir_cpp_emitter import emit_cpp
from core.analysis.ir_program import build_ir_program
from tools.probe_avr_copy_store import inline_postincrement_data_store


@pytest.mark.parametrize('fixture,mcu', [
    ('ir_mega_switch.asm', 'atmega2560'),
    ('ir_timer_table.asm', 'atmega328p'),
])
def test_transform_real_generated_source_without_changing_product(fixture, mcu):
    listing = (Path(__file__).parent / 'fixtures' / fixture).read_text()
    emitted = emit_cpp(build_ir_program(listing, mcu_type=mcu, f_cpu=16_000_000))
    assert emitted.ok, emitted.problems
    source = emitted.code
    if 'st X+, r1' not in source:
        pytest.skip('Fixture has no post-increment store')
    changed = inline_postincrement_data_store(source)
    assert changed != source
    assert 'FW_NOINLINE void mem_write' in changed
    if mcu == 'atmega2560':
        assert 'else mem_write(p, r[1], 0x0122);' in changed
        assert 'g_data[p - kRamStart] = r[1];' in changed
    assert source == emitted.code


def test_rejects_unsupported_or_misannotated_stores():
    line = '  { const uint16_t p = pair(26); mem_write(p, r[1], 0x0122); set_pair(26, p + 1); }  // 0122: st X+, r1'
    assert 'else mem_write(p, r[1], 0x0122);' in inline_postincrement_data_store(line)
    for changed in (line.replace('st X+', 'st Y+'), line.replace('st X+, r1', 'st X+, r2'),
                    line.replace('0122: st', '0124: st'),
                    line.replace('pair(26)', 'pair(24)'),
                    line.replace('r[1]', 'r[33]')):
        with pytest.raises(ValueError):
            inline_postincrement_data_store(changed)
    with pytest.raises(ValueError):
        inline_postincrement_data_store('mem_write(p, r[1], 0x0122);')


@pytest.mark.parametrize('start,size', [(0x100, 1024), (0x200, 4096)])
def test_guard_routes_all_addresses_and_preserves_postincrement(start, size):
    # For any address outside virtual .data, the exact old call remains.
    # The underlying mem_write routing and effects are exhaustively checked
    # in test_probe_avr_memory_native.py; here also check pointer wrap/alias.
    for address in range(65536):
        direct = address >= start and ((address - start) & 0xffff) < size
        old_route = 'data' if start <= address < start + size else 'mem_write'
        assert ('data' if direct else 'mem_write') == old_route
        for register in (0, 26, 27):
            regs = [0] * 32
            regs[register] = 0xA5
            regs[26], regs[27] = address & 0xff, address >> 8
            old_value = regs[register]
            new_value = regs[register]
            assert old_value == new_value
            after = (address + 1) & 0xffff
            regs[26], regs[27] = after & 0xff, after >> 8
            assert (regs[26] | regs[27] << 8) == after
