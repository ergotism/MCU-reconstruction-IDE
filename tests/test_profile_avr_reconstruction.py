"""Fail-closed behavior of the generic large-firmware diagnostic."""
from types import SimpleNamespace
from unittest.mock import patch

from tools.profile_avr_reconstruction import (profile, parse_avr_text_symbols, resolve_pc_symbol,
                                              possible_call_cycles, avr_disassembly_at_pcs)
from core.cpp_compiler import parse_avr_static_sram, parse_avr_static_sram_end


def test_elf_sram_sections_exclude_flash_and_fail_closed_when_missing():
    headers = '''Sections:
Idx Name          Size      VMA       LMA       File off  Algn
  0 .text         00012400  00000000  00000000  00000054  2**1
  1 .data         00000412  00800200  00012400  00012454  2**0
  2 .bss          00000ABC  00800612  00800612  00012866  2**0
  3 .noinit       00000040  008010CE  008010CE  00012866  2**0
  4 .eeprom       00000010  00810000  00810000  00012866  2**0
'''
    assert parse_avr_static_sram(headers) == 0x412 + 0xABC + 0x40
    assert parse_avr_static_sram_end(headers) == 0x110E
    assert parse_avr_static_sram('Sections:\nIdx Name Size VMA LMA') is None
    assert parse_avr_static_sram_end('Sections:\nIdx Name Size VMA LMA') is None
    assert parse_avr_static_sram('  0 .data WRONG 00800200 0 0') is None


def test_avr_pc_is_word_address_but_nm_symbol_is_byte_address():
    symbols = parse_avr_text_symbols('00000100 t fw::a()\n00000120 T fw::b()\n'
                                     '00000130 d ignored\n')
    assert len(symbols) == 2
    assert resolve_pc_symbol(0x91, symbols) == {
        'name': 'fw::b()', 'symbol_address_byte': 0x120,
        'pc_address_byte': 0x122, 'offset_byte': 2,
        'scope': 'nearest preceding symbol; not a call stack or exact source line'}
    assert resolve_pc_symbol(0x01, symbols) is None


def test_hotspot_pc_is_exact_instruction_not_nearest_symbol_or_byte_address():
    listing = '''00000100 <fw::main>:
 100: 0e 94 23 45  call 0x8a46
 104: 80 91 a0 00  lds r24, 0x00A0
 108: 08 95        ret
'''
    assert avr_disassembly_at_pcs(listing, [0x80, 0x82, 0x81, 0x84]) == {
        0x80: 'call 0x8a46', 0x82: 'lds r24, 0x00A0', 0x84: 'ret'}
    assert avr_disassembly_at_pcs(listing, [0x80],)[0x80] != 'fw::main'


def test_disassembly_rejects_unmatched_and_odd_byte_addresses():
    listing = ' 101: 00 00  nop\n 102: 00 00  nop\n'
    assert avr_disassembly_at_pcs(listing, [0x80, 0x81]) == {0x81: 'nop'}
    assert avr_disassembly_at_pcs('source.cpp:12\n', [0x50]) == {}


def test_indirect_edges_are_possible_cycles_not_proven_execution():
    functions = {a: SimpleNamespace(name=f'fn_{a}') for a in (0, 2, 4)}
    graph = {0: {2}, 2: {4}, 4: {2}}
    program = SimpleNamespace(functions=functions, callees_of=lambda a: graph[a])
    assert possible_call_cycles(program) == [['0x0002 fn_2', '0x0004 fn_4']]


def test_unsupported_ir_does_not_create_a_candidate(tmp_path):
    firmware = tmp_path / "input.hex"
    firmware.write_text(":00000001FF\n")
    fake_program = SimpleNamespace(
        records={0: {"mnemonic": "nop", "register_reads": [], "register_writes": []}},
        functions={0: SimpleNamespace(name="reset", addresses=[0])}, problems=[],
        reset_address=0, vectors=[],
        report=SimpleNamespace(unresolved_transfers=[], truncated=False),
        callees_of=lambda entry: set(),
    )
    with (patch("tools.profile_avr_reconstruction.AVRBackend") as backend,
          patch("tools.profile_avr_reconstruction.audit_flag_liveness",
                return_value={"status": "static_diagnostic_only"}),
          patch("tools.profile_avr_reconstruction.build_ir_program", return_value=fake_program),
          patch("tools.profile_avr_reconstruction.emit_cpp", return_value=SimpleNamespace(
              ok=False, code=None, problems=["indirect transfer"],
              unsupported={20: "indirect jump", 40: "indirect jump"}))):
        backend.return_value.disassemble.return_value = {"asm_text": "nop\n"}
        result = profile(firmware, "atmega2560", 16000000, tmp_path / "output")
    assert result["status"] == "blocked"
    assert result["unsupported_count"] == 2
    assert result["unsupported_reasons"] == {"indirect jump": 2}
    assert not (tmp_path / "output/candidate.hex").exists()
    assert (tmp_path / "output/diagnostic.json").exists()
