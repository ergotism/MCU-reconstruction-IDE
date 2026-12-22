from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.analysis.avr_semantics import (
    AVRDataSpace,
    MemoryAccessResult,
    PointerAddress,
    evaluate_branch_condition,
    execute_alu,
    execute_data_memory,
    execute_lpm,
    execute_register_transfer,
    execute_sreg_bit_instruction,
    pop_return_address,
    pop_stack_byte,
    push_return_address,
    push_stack_byte,
    resolve_avr_pointer,
    should_skip_next,
    skip_target_pc,
)


def bitwise_add(a: int, b: int) -> tuple[int, int, int]:
    carry = 0
    half_carry = 0
    result = 0
    for bit in range(8):
        total = ((a >> bit) & 1) + ((b >> bit) & 1) + carry
        result |= (total & 1) << bit
        carry = total >> 1
        if bit == 3:
            half_carry = carry
    return result, half_carry, carry


def bitwise_sub(a: int, b: int) -> tuple[int, int, int]:
    borrow = 0
    half_borrow = 0
    result = 0
    for bit in range(8):
        difference = ((a >> bit) & 1) - ((b >> bit) & 1) - borrow
        result |= (difference & 1) << bit
        borrow = int(difference < 0)
        if bit == 3:
            half_borrow = borrow
    return result, half_borrow, borrow


def test_add_and_sub_flags_exhaustively_against_bitwise_reference():
    for a in range(256):
        for b in range(256):
            result, h, c = bitwise_add(a, b)
            n = (result >> 7) & 1
            v = int(bool((not (a ^ b) & 0x80) and ((a ^ result) & 0x80)))
            add = execute_alu("add", a, b)
            assert add.value == result
            assert add.flags == {"H": h, "S": n ^ v, "V": v, "N": n, "Z": int(result == 0), "C": c}

            result, h, c = bitwise_sub(a, b)
            n = (result >> 7) & 1
            v = int(bool(((a ^ b) & (a ^ result) & 0x80)))
            sub = execute_alu("sub", a, b)
            assert sub.value == result
            assert sub.flags == {"H": h, "S": n ^ v, "V": v, "N": n, "Z": int(result == 0), "C": c}


def test_chained_carry_and_zero_semantics_and_compare_destination():
    adc = execute_alu("adc", 0xFF, 0x00, carry_in=1, old_z=1)
    assert adc.value == 0
    assert adc.flags["C"] == adc.flags["H"] == adc.flags["Z"] == 1

    sbc = execute_alu("sbc", 0x00, 0x00, carry_in=1, old_z=0)
    assert sbc.value == 0xFF
    assert sbc.flags["C"] == 1 and sbc.flags["Z"] == 0

    cpc = execute_alu("cpc", 0x22, 0x22, old_z=1)
    assert cpc.value == 0 and cpc.flags["Z"] == 1
    assert cpc.writes_destination is False
    cp = execute_alu("cp", 0x22, 0x22)
    assert cp.flags["Z"] == 1 and cp.writes_destination is False


def test_logic_unary_and_16bit_boundary_flags():
    assert execute_alu("and", 0x80, 0x80).flags == {"S": 1, "V": 0, "N": 1, "Z": 0}
    assert execute_alu("com", 0x00).flags["C"] == 1
    assert execute_alu("tst", 0x00).writes_destination is False
    assert execute_alu("inc", 0x7F).flags == {"S": 0, "V": 1, "N": 1, "Z": 0}
    assert execute_alu("dec", 0x80).flags["V"] == 1
    assert execute_alu("adiw", 0x7FFF, 1, width=16).flags == {"Z": 0, "N": 1, "V": 1, "S": 0, "C": 0}
    assert execute_alu("sbiw", 0x0000, 1, width=16).flags == {"Z": 0, "N": 1, "V": 0, "S": 1, "C": 1}


def test_branch_conditions_match_each_single_flag_truth_table():
    branches = {
        "breq": "Z", "brne": "Z", "brcs": "C", "brlo": "C", "brcc": "C", "brsh": "C",
        "brmi": "N", "brpl": "N", "brvs": "V", "brvc": "V", "brlt": "S", "brge": "S",
    }
    for branch, flag in branches.items():
        for bit in (0, 1):
            assert evaluate_branch_condition(branch, {flag: bit}) is (bool(bit) == (branch in {"breq", "brcs", "brlo", "brmi", "brvs", "brlt"}))
    with pytest.raises(ValueError):
        evaluate_branch_condition("breq", {})
    with pytest.raises(NotImplementedError):
        evaluate_branch_condition("brxx", {"Z": 0})


def test_skip_conditions_exhaustively_cover_byte_values_and_bit_positions():
    for value in range(256):
        for bit in range(8):
            is_set = bool(value & (1 << bit))
            assert should_skip_next("sbis", io_value=value, bit_index=bit) is is_set
            assert should_skip_next("sbic", io_value=value, bit_index=bit) is (not is_set)
            assert should_skip_next("sbrs", rd=value, bit_index=bit) is is_set
            assert should_skip_next("sbrc", rd=value, bit_index=bit) is (not is_set)
    for left in range(256):
        for right in range(256):
            assert should_skip_next("cpse", rd=left, rr=right) is (left == right)


def test_register_transfer_instructions_and_pair_overlap():
    initial = [i & 0xFF for i in range(32)]
    moved = execute_register_transfer("mov", initial, rd=3, operand=7)
    assert moved[3] == initial[7] and initial[3] != moved[3]
    loaded = execute_register_transfer("ldi", initial, rd=31, operand=0xA5)
    assert loaded[31] == 0xA5
    assert execute_register_transfer("movw", initial, rd=2, operand=0)[2:4] == initial[0:2]
    overlap = execute_register_transfer("movw", initial, rd=4, operand=2)
    assert overlap[4:6] == initial[2:4]
    swapped = execute_register_transfer("swap", initial, rd=1)
    assert swapped[1] == 0x10
    assert execute_register_transfer("ser", initial, rd=16)[16] == 0xFF
    assert execute_register_transfer("nop", initial) == initial
    with pytest.raises(ValueError):
        execute_register_transfer("ldi", initial, rd=15, operand=1)
    with pytest.raises(ValueError):
        execute_register_transfer("movw", initial, rd=3, operand=2)


def test_data_memory_load_store_modes_update_pointer_exactly():
    data = AVRDataSpace()
    data.write(0x0100, 0x42)
    loaded = execute_data_memory("ld", data, 0x0100, "X+")
    assert loaded == MemoryAccessResult(0x0100, 0x0101, 0x42, "post-increment")
    stored = execute_data_memory("st", data, 0x0101, "-Y", value=0xA5)
    assert stored.effective_address == 0x0100 and stored.updated_pointer == 0x0100
    assert data.read(0x0100) == 0xA5
    data.write(0x0107, 0x33)
    disp = execute_data_memory("ldd", data, 0x0103, "Z+4")
    assert disp.effective_address == 0x0107 and disp.updated_pointer == 0x0103 and disp.value == 0x33
    with pytest.raises(ValueError):
        execute_data_memory("ldd", data, 0x0100, "X")
    with pytest.raises(ValueError):
        execute_data_memory("st", data, 0x0100, "X", value=0x100)


def test_lpm_reads_flash_bytes_and_postincrements_z():
    flash = bytes([0x10, 0x20, 0x30])
    assert execute_lpm(flash, 1) == (0x20, 1)
    assert execute_lpm(flash, 1, postincrement=True) == (0x20, 2)
    assert execute_lpm({0x1234: 0xA7}, 0x1234, postincrement=True) == (0xA7, 0x1235)
    with pytest.raises(ValueError):
        execute_lpm(flash, 3)
    with pytest.raises(KeyError):
        execute_lpm({}, 1)


def test_data_space_io_aliasing_and_sbi_cbi_address_limits():
    data = AVRDataSpace()
    data.out_io(0x05, 0xA5)  # PORTB I/O address
    assert data.in_io(0x05) == 0xA5
    assert data.read(0x25) == 0xA5  # unified data-space alias
    data.write(0x5F, 0x80)
    assert data.in_io(0x3F) == 0x80  # SREG alias
    assert data.set_clear_io_bit("sbi", 0x05, 1) == 0xA7
    assert data.set_clear_io_bit("cbi", 0x05, 7) == 0x27
    with pytest.raises(ValueError):
        data.set_clear_io_bit("sbi", 0x20, 1)
    with pytest.raises(ValueError):
        data.out_io(0x40, 0)
    with pytest.raises(ValueError):
        data.read(0x900)


def test_avr_pointer_addressing_modes_and_wraparound():
    assert resolve_avr_pointer(0x0100, "X") == PointerAddress(0x0100, 0x0100, "direct")
    assert resolve_avr_pointer(0x0100, "X+") == PointerAddress(0x0100, 0x0101, "post-increment")
    assert resolve_avr_pointer(0x0100, "-X").effective_address == 0x00FF
    assert resolve_avr_pointer(0x0100, "-X").updated_pointer == 0x00FF
    assert resolve_avr_pointer(0xFFFF, "X+").updated_pointer == 0
    assert resolve_avr_pointer(0x0000, "-Y").effective_address == 0xFFFF
    assert resolve_avr_pointer(0x0100, "Y+0x3F").effective_address == 0x013F
    assert resolve_avr_pointer(0x0100, "Z+4").updated_pointer == 0x0100
    with pytest.raises(ValueError):
        resolve_avr_pointer(0x0100, "Y+64")
    with pytest.raises(ValueError):
        resolve_avr_pointer(0x0100, "X-")


def test_skip_pc_handles_one_and_two_word_following_instructions():
    assert skip_target_pc(0x0100, 2) == 0x0104
    assert skip_target_pc(0x0100, 4) == 0x0106
    with pytest.raises(ValueError):
        skip_target_pc(0x0101, 2)
    with pytest.raises(ValueError):
        skip_target_pc(0x0100, 6)


def test_call_return_address_word_encoding_and_stack_order():
    memory = {}
    sp = push_return_address(memory, 0x0100, 0x0006)
    assert sp == 0x00FE
    assert memory[0x0100] == 0x03  # byte PC 0x0006 is word PC 0x0003; LSB pushed first
    assert memory[0x00FF] == 0x00
    sp, pc = pop_return_address(memory, sp)
    assert (sp, pc) == (0x0100, 0x0006)

    sp = push_return_address(memory, 0x0100, 0x0124)
    sp, pc = pop_return_address(memory, sp)
    assert pc == 0x0124
    with pytest.raises(ValueError):
        push_return_address(memory, 0x0100, 0x8000)  # exceeds ATmega328P 14-bit word PC


def test_push_pop_stack_order_and_wraparound():
    memory = {}
    sp = push_stack_byte(memory, 0x0100, 0xA5)
    assert sp == 0x00FF and memory[0x0100] == 0xA5
    sp, value = pop_stack_byte(memory, sp)
    assert sp == 0x0100 and value == 0xA5
    assert push_stack_byte(memory, 0, 0x11) == 0xFFFF
    sp, value = pop_stack_byte(memory, 0xFFFF)
    assert sp == 0 and value == 0x11
    with pytest.raises(KeyError):
        pop_stack_byte({}, 0xFFFF)


def test_sreg_flag_set_clear_instructions_preserve_other_bits():
    pairs = {
        "sec": (0, 1), "clc": (0, 0), "sez": (1, 1), "clz": (1, 0),
        "sen": (2, 1), "cln": (2, 0), "sev": (3, 1), "clv": (3, 0),
        "ses": (4, 1), "cls": (4, 0), "seh": (5, 1), "clh": (5, 0),
        "set": (6, 1), "clt": (6, 0), "sei": (7, 1), "cli": (7, 0), "reti": (7, 1),
    }
    for mnemonic, (bit, expected) in pairs.items():
        for sreg in range(256):
            updated, value = execute_sreg_bit_instruction(mnemonic, sreg, value=0xA5)
            assert ((updated >> bit) & 1) == expected
            assert (updated & ~(1 << bit)) == (sreg & ~(1 << bit))
            assert value == 0xA5
    for bit in range(8):
        assert execute_sreg_bit_instruction("bset", 0, bit_index=bit)[0] == 1 << bit
        assert execute_sreg_bit_instruction("bclr", 0xFF, bit_index=bit)[0] == (0xFF & ~(1 << bit))


def test_bst_bld_round_trip_all_data_bits():
    for value in range(256):
        for bit in range(8):
            sreg, unchanged = execute_sreg_bit_instruction("bst", 0x00, value=value, bit_index=bit)
            assert unchanged == value
            assert bool(sreg & 0x40) is bool(value & (1 << bit))
            updated_sreg, updated_value = execute_sreg_bit_instruction("bld", sreg, value=0x00, bit_index=bit)
            assert updated_sreg == sreg
            assert bool(updated_value & (1 << bit)) is bool(value & (1 << bit))


def test_unsupported_opcode_and_invalid_operands_fail_loudly():
    with pytest.raises(NotImplementedError):
        execute_alu("mul", 2, 3)
    with pytest.raises(ValueError):
        execute_alu("add", 0x100, 1)
    with pytest.raises(ValueError):
        execute_alu("adiw", 0x10000, 1, width=16)
