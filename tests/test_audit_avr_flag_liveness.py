"""Count candidate sites without mistaking static sites for timing savings."""
from pathlib import Path

from core.analysis.ir_program import build_ir_program
from tools.audit_avr_flag_liveness import audit_flag_liveness


def test_dead_flags_are_counted_but_calls_isr_and_live_branches_remain_conservative():
    asm = (Path(__file__).parent / 'fixtures/ir_timer_table.asm').read_text()
    program = build_ir_program(asm, mcu_type='atmega328p', f_cpu=16_000_000)
    result = audit_flag_liveness(program)
    assert result['status'] == 'static_diagnostic_only'
    assert result['equivalence_proven'] is False
    assert result['flag_writing_function_pc_sites'] == (result['no_live_written_flags_sites'] +
                                                        result['live_written_flags_sites'])
    assert result['live_written_flags_sites'] > 0
    assert result['no_live_written_flags_sites'] > 0
    assert all(x['pc'].startswith('0x') for x in result['dead_site_examples'])
    assert 'not dynamic hits or time' in result['scope']
