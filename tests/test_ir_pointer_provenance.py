"""IR writer provenance is not a pointer address or execution trace."""
from pathlib import Path
from types import SimpleNamespace

import core.analysis.ir_pointer_provenance as provenance
from core.analysis.ir_pointer_provenance import pointer_writer_sites
from core.analysis.ir_program import IRFunction, build_ir_program


def test_real_precheck_loop_keeps_both_ldi_and_postincrement_writer():
    asm = (Path(__file__).parent / 'fixtures' / 'ir_timer_table.asm').read_text()
    program = build_ir_program(asm, mcu_type='atmega328p', f_cpu=16_000_000)
    site = next(x for x in pointer_writer_sites(program) if x['pc'] == '0x0080')
    assert site['pair'] == 'X' and site['pointer_operand'] == 'X+'
    assert site['register_writers']['r26']['pcs'] == ['0x007A', '0x0080']
    assert site['register_writers']['r27']['pcs'] == ['0x007C', '0x0080']
    assert not site['register_writers']['r26']['unknown_entry_or_call']
    assert 'address' not in site
    assert site['prior_ir_hypotheses'] == [{
        'source': 'inferred-x-postincrement-loop', 'space_hypothesis': 'sram',
        'resolved_by_prior_analysis': True}]
    assert all('address' not in item for item in site['prior_ir_hypotheses'])


def _program(records):
    fn = IRFunction(0, 'test', sorted(records))
    return SimpleNamespace(records=records, flash={}, functions={0: fn})


def _rec(pc, mnemonic, operands, writes=(), target=None):
    return {'address': f'0x{pc:04X}', 'mnemonic': mnemonic, 'operands': list(operands),
            'register_writes': list(writes), 'size_bytes': 2,
            'target': None if target is None else f'0x{target:04X}'}


def test_join_of_branched_register_writers_does_not_choose_an_address():
    ir = _program({
        0: _rec(0, 'brne', ['loc_0006'], target=6),
        2: _rec(2, 'ldi', ['r26', '0x10'], ['r26']),
        4: _rec(4, 'rjmp', ['loc_0008'], target=8),
        6: _rec(6, 'ldi', ['r26', '0x20'], ['r26']),
        8: _rec(8, 'ld', ['r0', 'X'], ['r0']),
        10: _rec(10, 'st', ['X+', 'r0'], ['r26', 'r27']),
        12: _rec(12, 'ldd', ['r1', 'Y+2'], ['r1']),
        14: _rec(14, 'ret', []),
    })
    sites = pointer_writer_sites(ir)
    assert [s['pc'] for s in sites] == ['0x0008', '0x000A', '0x000C']
    assert sites[0]['register_writers']['r26']['pcs'] == ['0x0002', '0x0006']
    assert sites[0]['register_writers']['r27']['unknown_entry_or_call']
    assert sites[1]['register_writers']['r26']['pcs'] == ['0x0002', '0x0006']
    assert sites[2]['register_writers']['r28']['unknown_entry_or_call']
    assert all('address' not in s for s in sites)


def test_budget_exhaustion_discards_partial_provenance(monkeypatch):
    ir = _program({
        0: _rec(0, 'ldi', ['r26', '0x10'], ['r26']),
        2: _rec(2, 'st', ['X', 'r0']),
        4: _rec(4, 'ret', []),
    })
    monkeypatch.setattr(provenance, '_MAX_STEPS', 1)
    result = pointer_writer_sites(ir)[0]
    assert result['status'] == 'budget-exceeded'
    assert result['register_writers']['r26']['pcs'] == []
    assert result['register_writers']['r26']['unknown_entry_or_call']


def test_postincrement_is_a_writer_only_after_access_and_call_invalidates():
    ir = _program({
        0: _rec(0, 'ldi', ['r26', '0x10'], ['r26']),
        2: _rec(2, 'ldi', ['r27', '0x00'], ['r27']),
        4: _rec(4, 'st', ['X+', 'r0'], ['r26', 'r27']),
        6: _rec(6, 'ld', ['r1', 'X'], ['r1']),
        8: _rec(8, 'call', ['sub_0010'], target=16),
        10: _rec(10, 'st', ['X', 'r1']),
        12: _rec(12, 'ret', []),
    })
    sites = pointer_writer_sites(ir)
    assert sites[0]['register_writers']['r26']['pcs'] == ['0x0000']
    assert sites[1]['register_writers']['r26']['pcs'] == ['0x0004']
    assert sites[2]['register_writers']['r26']['pcs'] == []
    assert sites[2]['register_writers']['r26']['unknown_entry_or_call']
