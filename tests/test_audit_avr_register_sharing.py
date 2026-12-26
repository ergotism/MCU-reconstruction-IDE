"""Register sharing is evidence against blind localization, never approval."""
from pathlib import Path

from core.analysis.ir_program import build_ir_program
from tools.audit_avr_register_sharing import audit_register_sharing


def _fixture():
    asm = (Path(__file__).parent / 'fixtures/ir_timer_table.asm').read_text()
    return build_ir_program(asm, mcu_type='atmega328p', f_cpu=16_000_000)


def test_reset_isr_and_callee_uses_are_reported_without_safe_local_claim():
    report = audit_register_sharing(_fixture())
    assert report['status'] == 'static_diagnostic_only'
    assert report['equivalence_proven'] is False
    assert report['function_count'] == 4
    assert report['reset_reachable_functions'] >= 2
    assert report['isr_reachable_functions'] >= 1
    assert 'r24' in report['registers_touched_in_multiple_functions']
    assert 'r24' in report['registers_touched_on_reset_and_isr_paths']
    assert 'unshared use does not certify safe' in report['scope']


def test_unknown_and_overlapping_records_cannot_claim_private_registers():
    program = _fixture()
    # Emitted functions may overlap and some IR sites may lack register metadata.
    isr = next(f for f in program.functions.values() if f.is_isr)
    reset = program.functions[program.reset_address]
    reset.addresses.append(isr.addresses[0])
    program.records[isr.addresses[0]]['register_reads'].append('not_a_register')
    report = audit_register_sharing(program)
    assert report['unrecognized_register_references'] >= 2
    assert report['equivalence_proven'] is False
    assert 'safe_locals' not in report
