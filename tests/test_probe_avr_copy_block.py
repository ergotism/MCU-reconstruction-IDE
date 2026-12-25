"""Guarded two-instruction copy block must preserve the original fallback."""
import pytest

from pathlib import Path

from core.analysis.ir_cpp_emitter import _flash_code, emit_cpp
from core.analysis.ir_program import build_ir_program
from tools.probe_avr_copy_block import direct_copy_block_source


def _source(far=True, reg=0, store_reg=None, flash_at='0x0374', store_at='0x0376',
            second_line=''):
    bits = 32 if far else 16
    flash = '\n'.join(_flash_code([(0, b'\x01\xa5\x03'), (0x4000, b'\x91')], far=far))
    z = 'far_z()' if far else 'pair(30)'
    inc = 'set_far_z(p + 1)' if far else 'set_pair(30, p + 1)'
    op = 'elpm' if far else 'lpm'
    store_reg = reg if store_reg is None else store_reg
    body = (f'  {{ const uint{bits}_t p = {z}; r[{reg}] = fw_lpm(p, {flash_at}); '
            f'{inc}; }}  // 0374: {op} r{reg}, Z+\n'
            f'{second_line}'
            f'  {{ const uint16_t p = pair(26); mem_write(p, r[{reg}], {store_at}); '
            f'set_pair(26, p + 1); }}  // 0376: st X+, r{store_reg}\n')
    return flash + '\n' + body, body


@pytest.mark.parametrize('far', [False, True])
def test_exact_adjacent_pair_keeps_fallback_and_interrupt_guard(far):
    source, original = _source(far)
    changed = direct_copy_block_source(source)
    assert changed != source
    assert '!(SREG & 0x80)' in changed
    assert 'block_x >= kRamStart' in changed
    assert 'g_data[block_x - kRamStart] = r[0];' in changed
    assert 'else {' in changed
    for line in original.splitlines():
        assert line.lstrip() in changed
    assert changed.count('pgm_read_byte') > source.count('pgm_read_byte')
    with pytest.raises(ValueError):
        direct_copy_block_source(changed)


def test_accepts_genuinely_emitted_ir_pair_and_rejects_untouched_fixture():
    asm = (Path(__file__).parent / 'fixtures/ir_mega_switch.asm').read_text()
    # The fixture has an ELPM immediately before an OUT. Alter only that
    # instruction in this synthetic IR, not the product generator or HEX.
    changed = asm.replace('out 0x14, r24  ; 0x01B4: 84 bb',
                          'st X+, r24  ; 0x01B4: 8d 93')
    assert changed != asm
    for text, accepted in ((asm, False), (changed, True)):
        result = emit_cpp(build_ir_program(text, mcu_type='atmega2560', f_cpu=16_000_000))
        assert result.ok, result.problems
        if accepted:
            transformed = direct_copy_block_source(result.code)
            assert 'guarded IR copy block' in transformed
            assert 'L_01B4:' not in transformed
        else:
            with pytest.raises(ValueError):
                direct_copy_block_source(result.code)


@pytest.mark.parametrize('damage', [
    lambda s: s.replace('0x01, 0xA5, 0x03,', '0x01, 0xA5,'),
    lambda s: s.replace('flash_0000[] PROGMEM', 'other_0000[] PROGMEM'),
    lambda s: s + '\nL_0376:\n',
    lambda s: s.replace('0x0003) return', '0x0004) return'),
])
def test_flash_layout_or_nonlocal_cfg_entry_rejected(damage):
    source, _ = _source()
    with pytest.raises(ValueError):
        direct_copy_block_source(damage(source))


@pytest.mark.parametrize('variation', [
    {'reg': 26}, {'store_reg': 1}, {'store_at': '0x0378'},
    {'second_line': 'L_0376:\n'},
    {'second_line': '  loop_sync();\n'},
])
def test_aliases_entry_points_and_bad_annotations_fail_closed(variation):
    source, _ = _source(**variation)
    with pytest.raises(ValueError):
        direct_copy_block_source(source)
