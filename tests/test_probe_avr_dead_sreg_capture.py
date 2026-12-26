"""A bounded compiler experiment must preserve every nonselected call site."""
from pathlib import Path

import pytest

from core.analysis.ir_cpp_emitter import emit_cpp
from core.analysis.ir_program import build_ir_program
from tools.probe_avr_dead_sreg_capture import omit_dead_sreg_capture


def _source():
    asm = (Path(__file__).parent / 'fixtures/ir_timer_table.asm').read_text()
    return emit_cpp(build_ir_program(asm, mcu_type='atmega328p', f_cpu=16_000_000)).code


def test_trial_changes_only_zero_live_binary_call_sites():
    source = _source()
    assert source is not None
    # Force one dead-flags binary site, retaining all other emitted statements.
    sample = 'r[24] = do_add(r[24], r[25], 0x00);'
    source = source.replace('namespace fw {', 'namespace fw {\n' + sample, 1)
    changed = omit_dead_sreg_capture(source)
    assert 'r[24] = do_add_nf(r[24], r[25]);' in changed
    assert '__asm__ volatile("add %0, %1" : "+r"(a) : "r"(b));' in changed
    assert 'FW_BINARY(do_add, "add")' in changed
    assert changed.replace('r[24] = do_add_nf(r[24], r[25]);', sample) != source  # helpers added
    with pytest.raises(ValueError):
        omit_dead_sreg_capture(changed)
    with pytest.raises(ValueError):
        omit_dead_sreg_capture('int main(){}')


def test_unselected_live_flag_or_immediate_operand_remains_unchanged():
    source = _source().replace('namespace fw {',
                               'namespace fw {\n'
                               'r[24] = do_add(r[24], r[25], 0x02);\n'
                               'r[26] = do_sub(r[26], 0x05, 0x00);\n'
                               'r[24] = do_add(r[24], r[25], 0x00);', 1)
    changed = omit_dead_sreg_capture(source)
    assert 'do_add(r[24], r[25], 0x02)' in changed
    assert 'do_sub(r[26], 0x05, 0x00)' in changed
