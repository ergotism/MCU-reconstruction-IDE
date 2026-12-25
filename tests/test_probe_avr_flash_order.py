"""A Flash guard order experiment must preserve every selected chunk."""
import pytest

from tools.probe_avr_flash_order import reordered_flash_source
from core.analysis.ir_cpp_emitter import _flash_code


def _sample(width=32):
    return (f'FW_NOINLINE uint8_t fw_lpm(uint{width}_t a, uint{width}_t at) {{\n'
            f'  if ((uint{width}_t)(a - 0x0000) < 0x4000) return pgm_read_byte_far(flash_0000 + a);\n'
            f'  if ((uint{width}_t)(a - 0x4000) < 0x262C) return pgm_read_byte_far(flash_4000 + a);\n'
            '  trap(at);\n}\n')


def test_real_emitter_flash_layout_is_recognized():
    source = '\n'.join(_flash_code([(0, b'\x01\x02'), (0x4000, b'\x03\x04')], far=True))
    changed = reordered_flash_source(source)
    assert changed != source
    assert sorted(source.splitlines()) == sorted(changed.splitlines())


@pytest.mark.parametrize('width', [16, 32])
def test_disjoint_flash_guards_reversed_without_changing_arrays_or_trap(width):
    before = _sample(width)
    after = reordered_flash_source(before)
    assert after != before
    assert after.index('a - 0x4000') < after.index('a - 0x0000')
    assert sorted(before.splitlines()) == sorted(after.splitlines())
    # Each address matches the same (unique) range irrespective of order.
    for a in range(0, 1 << min(width, 16)):
        selected = [start for start, size in ((0, 0x4000), (0x4000, 0x262C))
                    if (a - start) % (1 << width) < size]
        assert len(selected) <= 1


@pytest.mark.parametrize('source', [
    _sample().replace('0x4000) < 0x262C', '0x3000) < 0x262C'),
    _sample().replace('0x4000) < 0x262C', '0xFFFFFF00) < 0x262C'),
    _sample().replace('  if ((uint32_t)(a - 0x4000) < 0x262C)', '  while ((uint32_t)(a - 0x4000) < 0x262C)'),
    _sample().replace('  if ((uint32_t)(a - 0x4000) < 0x262C) return pgm_read_byte_far(flash_4000 + a);\n', ''),
])
def test_unknown_or_overlapping_layout_rejected(source):
    with pytest.raises(ValueError):
        reordered_flash_source(source)
