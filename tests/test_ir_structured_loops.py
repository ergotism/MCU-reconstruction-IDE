"""One-entry loop CFG must be proved before emitting a structured do/while."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.analysis.ir_cpp_emitter import CppEmitResult, emit_cpp
from core.analysis.ir_behavioral_cpp import emit_behavioral_cpp
from core.analysis.ir_program import IRFunction, build_ir_program
from core.analysis.ir_structured_loops import structure_copy_loops


BASE = (Path(__file__).parent / 'fixtures' / 'ir_timer_table.asm').read_text()
PREHEADER = 'rjmp loc_0082  ; 0x007E: 01 c0'
DIRECT = 'rjmp loc_0080  ; 0x007E: 00 c0'


def emitted(raw=BASE):
    program = build_ir_program(raw, mcu_type='atmega328p', f_cpu=16_000_000)
    code = emit_cpp(program)
    assert code.ok, code.problems
    return program, code


def test_generic_five_instruction_flash_copy_cfg_and_emitted_form():
    base = 0x0300
    records = {
        base: {'mnemonic': 'elpm', 'operands': ['r0', 'Z+'], 'size_bytes': 2},
        base + 2: {'mnemonic': 'st', 'operands': ['X+', 'r0'], 'size_bytes': 2},
        base + 4: {'mnemonic': 'cpi', 'operands': ['r26', '0xC2'], 'size_bytes': 2},
        base + 6: {'mnemonic': 'cpc', 'operands': ['r27', 'r17'], 'size_bytes': 2},
        base + 8: {'mnemonic': 'brne', 'operands': [], 'target': '0x0300', 'size_bytes': 2},
    }
    fn = IRFunction(base, 'copy', sorted(records))
    ir = SimpleNamespace(records=records, flash={}, functions={base: fn})
    # No jump into the loop: a five-instruction do/while is allowed.
    code = ('L_0300:\n'
            '  { const uint32_t p = far_z(); r[0] = fw_lpm(p, 0x0300); set_far_z(p + 1); }  // 0300: elpm r0, Z+\n'
            '  { const uint16_t p = pair(26); mem_write(p, r[0], 0x0302); set_pair(26, p + 1); }  // 0302: st X+, r0\n'
            '  do_cp(r[26], 0xC2, 0x03);  // 0304: cpi r26, 0xC2\n'
            '  do_cpc(r[27], r[17], 0x3F);  // 0306: cpc r27, r17\n'
            '  loop_sync();\n'
            '  if (!(sr & 0x02)) goto L_0300;  // 0308: brne loc_0300\n'
            '  after();\n')
    result = structure_copy_loops(ir, code)
    assert result.addresses == (base,)
    assert 'do {  // structured IR copy loop 0x0300..0x0308' in result.code
    assert 'fw_lpm(p, 0x0300)' in result.code
    assert 'mem_write(p, r[0], 0x0302)' in result.code
    assert 'after();' in result.code
    fn.addresses.insert(0, base - 2)
    records[base - 2] = {'mnemonic': 'rjmp', 'operands': [], 'target': '0x0302',
                         'address': '0x02FE', 'size_bytes': 2}
    assert structure_copy_loops(ir, code).count == 0


def test_direct_preheader_to_comparison_preserves_skip_path():
    program, code = emitted()
    result = structure_copy_loops(program, code.code)
    assert result.addresses == (0x0080,)
    assert 'while (true) {  // structured IR copy loop with precheck' in result.code
    assert 'L_0082:\n  do_cp(' in result.code
    assert 'if (sr & 0x02) break;' in result.code
    assert 'goto L_0082;' in result.code
    changed = code.code.replace('  goto L_0082;  // 007E: rjmp',
                                '  goto L_0080;  // 007E: rjmp')
    with pytest.raises(ValueError, match='preheader source changed'):
        structure_copy_loops(program, changed)


def test_single_entry_preserves_statements_flags_sync_and_exit():
    program, code = emitted(BASE.replace(PREHEADER, DIRECT))
    result = structure_copy_loops(program, code.code)
    assert result.addresses == (0x0080,)
    left = code.code.split('L_0080:', 1)[1].split('  push16(', 1)[0]
    right = result.code.split('L_0080:', 1)[1].split('  push16(', 1)[0]
    for fragment in ('mem_write(p, r[1], 0x0080);',
                     'do_cp(r[26], 0x01, 0x03);',
                     'do_cpc(r[27], r[18], 0x3F);',
                     'loop_sync();'):
        assert left.count(fragment) == right.count(fragment) == 1
    assert '  do {' in right and '} while (!(sr & 0x02));' in right
    assert 'goto L_0080;' not in right
    assert '  loop_sync();\n  } while' in right
    assert '  push16(' in result.code  # exit retained
    annotated = emit_behavioral_cpp(program, code)
    assert annotated.ok and annotated.structured_loops == 1
    assert 'io_DDRB' in annotated.code


@pytest.mark.parametrize('old,new', [
    ('st X+, r1  ; 0x0080: 1d 92', 'st X+, r26  ; 0x0080: ad 93'),
    ('cpc r27, r18  ; 0x0084: b2 07', 'cpc r27, r1  ; 0x0084: b1 07'),
    ('brne loc_0080  ; 0x0086: e1 f7', 'brne loc_0082  ; 0x0086: d9 f7'),
])
def test_aliases_other_entry_or_wrong_backedge_do_not_structure(old, new):
    program, code = emitted(BASE.replace(PREHEADER, DIRECT).replace(old, new))
    assert structure_copy_loops(program, code.code).count == 0


def test_changed_emitter_body_fails_closed_instead_of_rewriting():
    program, code = emitted(BASE.replace(PREHEADER, DIRECT))
    changed = code.code.replace('  loop_sync();\n  if (!(sr & 0x02)) goto L_0080;',
                                '  mem_write(0x20, 0, 0);\n  if (!(sr & 0x02)) goto L_0080;')
    assert changed != code.code
    with pytest.raises(ValueError, match='extra CFG'):
        structure_copy_loops(program, changed)
    assert not emit_behavioral_cpp(program, CppEmitResult(changed)).ok
