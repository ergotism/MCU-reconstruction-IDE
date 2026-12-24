"""The two optional transforms must compose without mutating product code."""
from pathlib import Path

import pytest

from core.analysis.ir_cpp_emitter import emit_cpp
from core.analysis.ir_program import build_ir_program
from tools.probe_avr_combined_startup import combined_startup_source
from tools.probe_avr_copy_store import inline_postincrement_data_store
from tools.probe_avr_flash_inline import inline_flash_read_source


@pytest.mark.parametrize('listing,mcu', [
    ('ir_mega_switch.asm', 'atmega2560'),
    ('ir_timer_table.asm', 'atmega328p'),
])
def test_independent_flash_and_store_edits_commute_on_real_emitter(listing, mcu):
    program = build_ir_program((Path(__file__).parent / 'fixtures' / listing).read_text(),
                               mcu_type=mcu, f_cpu=16_000_000)
    emitted = emit_cpp(program)
    assert emitted.ok, emitted.problems
    source = emitted.code
    if 'st X+, r1' not in source or 'FW_NOINLINE uint8_t fw_lpm' not in source:
        pytest.skip('Fixture does not exercise both operations')
    result = combined_startup_source(source)
    assert result != source
    assert result == inline_postincrement_data_store(inline_flash_read_source(source))
    assert result == inline_flash_read_source(inline_postincrement_data_store(source))
    assert 'FW_NOINLINE void mem_write' in result
    assert source == emitted.code
    with pytest.raises(ValueError):
        combined_startup_source(result)


def test_missing_flash_or_store_fails_closed():
    with pytest.raises(ValueError):
        combined_startup_source('FW_NOINLINE uint8_t fw_lpm(uint16_t a, uint16_t at) {}')
