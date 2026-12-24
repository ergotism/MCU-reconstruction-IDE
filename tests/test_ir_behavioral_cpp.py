"""Named I/O source is an independently compilable, unverified IR view."""
import json
from pathlib import Path

import pytest

from core.analysis.ir_behavioral_cpp import emit_behavioral_cpp
from core.analysis.ir_cpp_emitter import CppEmitResult, emit_cpp
from core.analysis.ir_program import build_ir_program
from core.cpp_compiler import CppCompiler


def _sample(name='ir_timer_table.asm', mcu='atmega328p'):
    asm = (Path(__file__).parent / 'fixtures' / name).read_text()
    program = build_ir_program(asm, mcu_type=mcu, f_cpu=16_000_000)
    return program, emit_cpp(program)


def test_names_static_io_without_rewriting_virtual_memory_or_state():
    program, emitted = _sample()
    result = emit_behavioral_cpp(program, emitted)
    assert result.ok and result.named_accesses >= 5
    assert 'constexpr uint8_t io_DDRB = 0x04;' in result.code
    assert '_SFR_IO8(io_DDRB) = r[24];  // 00C6' in result.code
    assert 'constexpr uint16_t mem_TCCR2A = 0xB0;' in result.code
    assert '// Static I/O sites (not an execution trace): ' in result.code
    assert 'pointer data accesses (may reach I/O, not resolved)' in result.code
    assert any(site['register'] == 'DDRB' and site['access'] == 'write'
               for site in result.io_sites)
    assert any(site['mnemonic'] == 'st' for site in result.unresolved_pointer_sites)
    assert len(result.io_sites) == result.named_accesses
    assert all('address' not in site for site in result.unresolved_pointer_sites)
    assert json.loads(json.dumps(result.io_sites))[0]['pc'].startswith('0x')
    assert '_SFR_MEM8(mem_TCCR2A) = r[24];  // 00CA' in result.code
    assert 'mem_write(p, r[1], 0x0080)' in result.code  # pointer: no invented register name
    assert 'ISR(__vector_7)' in result.code
    assert 'timing NOT_VERIFIED' in result.code
    assert emitted.code != result.code and 'io_DDRB' not in emitted.code
    assert not emit_behavioral_cpp(program, CppEmitResult(result.code)).ok


def _bit_sample():
    asm = (Path(__file__).parent / 'fixtures' / 'ir_timer_table.asm').read_text()
    # Substitute a direct bit write at the same 2-byte PC, without adding a
    # pin- or firmware-specific special case to the transformer.
    asm = asm.replace('out 0x04, r24  ; 0x00C6: 84 b9',
                      'sbi 0x04, 5  ; 0x00C6: 25 9a')
    program = build_ir_program(asm, mcu_type='atmega328p', f_cpu=16_000_000)
    return program, emit_cpp(program)


def test_bit_sites_preserve_exact_operand_and_only_use_profile_pin_hints():
    program, emitted = _bit_sample()
    assert emitted.ok, emitted.unsupported
    result = emit_behavioral_cpp(program, emitted)
    assert result.ok, result.problems
    sites = [site for site in result.io_sites if site['pc'] == '0x00C6']
    assert len(sites) == 1
    assert sites[0]['register'] == 'DDRB'
    assert sites[0]['bit'] == 5 and sites[0]['bit_label'] == 'DDB5'
    assert sites[0]['access'] == 'set-bit' and sites[0]['address_space'] == 'io'
    assert '_SFR_IO8(io_DDRB) |= _BV(5);' in result.code
    assert 'bit DDB5; profile hint only' in result.code
    assert 'DDRB.DDB5 set-bit' in result.code
    # An inconsistent bit expression must not acquire an authoritative label.
    tampered = emitted.code.replace('_BV(5);  // 00C6:', '_BV(4);  // 00C6:')
    assert tampered != emitted.code
    refused = emit_behavioral_cpp(program, CppEmitResult(tampered))
    assert not refused.ok and 'Bit operand differs from IR' in refused.problems[0]


def test_mega_registers_depend_on_selected_mcu_not_a_blink_template():
    program, emitted = _sample('ir_mega_switch.asm', 'atmega2560')
    result = emit_behavioral_cpp(program, emitted)
    assert result.ok and result.named_accesses > 0
    assert 'namespace fw' in result.code and 'fw_lpm(' in result.code


def test_address_mismatch_is_never_silently_labelled():
    program, emitted = _sample()
    tampered = emitted.code.replace('_SFR_IO8(0x04) = r[24];  // 00C6',
                                    '_SFR_IO8(0x05) = r[24];  // 00C6')
    assert tampered != emitted.code
    result = emit_behavioral_cpp(program, CppEmitResult(tampered))
    assert not result.ok
    assert 'differs from IR' in result.problems[0]


def test_incomplete_ir_and_unknown_layout_refuse_candidate():
    program, emitted = _sample()
    assert not emit_behavioral_cpp(program, CppEmitResult(None, ['unsupported'])).ok
    assert not emit_behavioral_cpp(program, CppEmitResult('int main() {}')).ok


def test_behavioral_candidate_compiles_as_separate_avr_hex(tmp_path):
    compiler = CppCompiler()
    if not (compiler.gpp_path and compiler.objcopy_path):
        pytest.skip('avr-g++ and avr-objcopy unavailable locally')
    for name, mcu in (('ir_timer_table.asm', 'atmega328p'),
                      ('ir_mega_switch.asm', 'atmega2560'),
                      ('bit_sample', 'atmega328p')):
        program, emitted = _bit_sample() if name == 'bit_sample' else _sample(name, mcu)
        result = emit_behavioral_cpp(program, emitted)
        built = compiler.compile_cpp(result.code, tmp_path / (mcu + '.hex'), mcu_type=mcu)
        assert built['success'], built.get('error')
