"""Direct UART flag/data reads must retain exactly one ordered bus access.

This checks the generated source, not cycle accuracy or indirect accesses.
"""
from pathlib import Path

import pytest

from core.analysis.ir_cpp_emitter import _Translator, emit_cpp
from core.analysis.ir_io_access_audit import audit_direct_io_accesses
from core.analysis.ir_program import build_ir_program


def _program(mcu='atmega328p'):
    asm = (Path(__file__).parent / 'fixtures/ir_timer_table.asm').read_text()
    # Replace two sequential, equal-sized direct instructions. The audit is
    # keyed to IR addresses, never to a special case for these UART registers.
    asm = asm.replace('sts 0x00B0, r24  ; 0x00CA: 80 93 b0 00',
                      'lds r24, 0x00C0  ; 0x00CA: 80 91 c0 00')
    asm = asm.replace('sts 0x00B3, r25  ; 0x00D0: 90 93 b3 00',
                      'lds r25, 0x00C6  ; 0x00D0: 90 91 c6 00')
    return build_ir_program(asm, mcu_type=mcu, f_cpu=16_000_000)


def test_uart_status_precedes_single_data_read_and_isr_is_preserved():
    program = _program()
    result = emit_cpp(program)
    assert result.ok, (result.problems, result.unsupported)
    source = result.code
    assert source.index('_SFR_MEM8(0xC0);  // 00CA: lds') < source.index('_SFR_MEM8(0xC6);  // 00D0: lds')
    assert source.count('_SFR_MEM8(0xC0);  // 00CA: lds') == 1
    assert source.count('_SFR_MEM8(0xC6);  // 00D0: lds') == 1
    assert 'ISR(__vector_7)' in source and 'reti' in source
    assert 'static volatile uint8_t g_data[' in source
    assert audit_direct_io_accesses(program, source, 0x100) == ()


def test_same_ir_pc_in_two_emitted_functions_audits_each_copy():
    program = _program()
    source = emit_cpp(program).code
    line = next(line for line in source.splitlines() if '// 00CA: lds ' in line)
    assert audit_direct_io_accesses(program, source + '\n' + line, 0x100) == ()
    corrupt_copy = line.replace('_SFR_MEM8(0xC0)', '_SFR_MEM8(0xC6)')
    assert '0x00CA' in ' '.join(audit_direct_io_accesses(
        program, source + '\n' + corrupt_copy, 0x100))


def test_emitter_refuses_a_mistranslated_volatile_access(monkeypatch):
    original = _Translator.translate

    def mistranslate(self, function, address, live):
        code = original(self, function, address, live)
        if address == 0x00CA:
            return [line.replace('_SFR_MEM8(0xC0)', '_SFR_MEM8(0xC6)') for line in code]
        return code

    monkeypatch.setattr(_Translator, 'translate', mistranslate)
    result = emit_cpp(_program())
    assert not result.ok
    assert any('0x00CA' in reason for reason in result.problems)


def test_two_ir_udr_reads_are_not_deduplicated():
    program = _program()
    # A second explicit read may consume the next byte: it must not be
    # silently merged with the earlier UDR instruction.
    record = program.records[0x00D4]
    record['mnemonic'] = 'lds'
    record['operands'] = ['r26', '0x00C6']
    result = emit_cpp(program)
    assert result.ok, (result.problems, result.unsupported)
    assert result.code.count('_SFR_MEM8(0xC6);  //') == 2
    assert audit_direct_io_accesses(program, result.code, 0x100) == ()


@pytest.mark.parametrize('replacement', [
    '_SFR_MEM8(0xC6)',
    '_SFR_MEM8(0xC0) + _SFR_MEM8(0xC0)',
    'r[24]',
])
def test_audit_rejects_corrupted_status_read(replacement):
    program = _program()
    source = emit_cpp(program).code
    broken = source.replace('_SFR_MEM8(0xC0);  // 00CA: lds',
                            replacement + ';  // 00CA: lds', 1)
    assert broken != source
    assert '0x00CA' in ' '.join(audit_direct_io_accesses(program, broken, 0x100))
