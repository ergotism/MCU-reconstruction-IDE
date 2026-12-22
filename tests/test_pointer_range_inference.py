from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.analysis.asm_reachability import _infer_x_postincrement_loop_range
from core.analysis.static_analyzer import ParsedInsn


def ins(addr: int, mnemonic: str, *operands: str) -> ParsedInsn:
    return ParsedInsn(
        line_no=1,
        addr=addr,
        addr_hex=f"0x{addr:04X}",
        mnemonic=mnemonic,
        ops_raw=", ".join(operands),
        operands=tuple(operands),
        comment="",
        func_name="reset_handler",
        func_addr_hex="0x00B8",
        section=".text",
    )


def test_recognizes_x_postincrement_store_loop_with_exclusive_end():
    instructions = [
        ins(0x00C4, "ldi", "r18", "0x01"),
        ins(0x00C6, "ldi", "r26", "0x00"),
        ins(0x00C8, "ldi", "r27", "0x01"),
        ins(0x00CC, "st", "X+", "r1"),
        ins(0x00CE, "cpi", "r26", "0x09"),
        ins(0x00D0, "cpc", "r27", "r18"),
        ins(0x00D2, "brne", "loc_00cc"),
    ]
    assert _infer_x_postincrement_loop_range(instructions[3], instructions, {"loc_00cc": 0x00CC}) == (0x0100, 0x0109)


def test_does_not_infer_if_bound_register_is_modified_after_setup():
    instructions = [
        ins(0x00C4, "ldi", "r18", "0x01"),
        ins(0x00C6, "eor", "r18", "r18"),
        ins(0x00C8, "ldi", "r26", "0x00"),
        ins(0x00CA, "ldi", "r27", "0x01"),
        ins(0x00CC, "st", "X+", "r1"),
        ins(0x00CE, "cpi", "r26", "0x09"),
        ins(0x00D0, "cpc", "r27", "r18"),
        ins(0x00D2, "brne", "loc_00cc"),
    ]
    assert _infer_x_postincrement_loop_range(instructions[4], instructions, {"loc_00cc": 0x00CC}) is None


def test_does_not_infer_if_loop_target_skips_the_store():
    instructions = [
        ins(0x00C4, "ldi", "r18", "0x01"),
        ins(0x00C6, "ldi", "r26", "0x00"),
        ins(0x00C8, "ldi", "r27", "0x01"),
        ins(0x00CC, "st", "X+", "r1"),
        ins(0x00CE, "cpi", "r26", "0x09"),
        ins(0x00D0, "cpc", "r27", "r18"),
        ins(0x00D2, "brne", "loc_00ce"),
    ]
    assert _infer_x_postincrement_loop_range(instructions[3], instructions, {"loc_00ce": 0x00CE}) is None


def test_does_not_infer_if_loop_condition_is_ambiguous():
    instructions = [
        ins(0x00C4, "ldi", "r18", "0x01"),
        ins(0x00C6, "ldi", "r26", "0x00"),
        ins(0x00C8, "ldi", "r27", "0x01"),
        ins(0x00CC, "st", "X+", "r1"),
        ins(0x00CE, "cpi", "r26", "0x09"),
        ins(0x00D0, "cpc", "r27", "r18"),
        ins(0x00D2, "breq", "loc_00cc"),
    ]
    assert _infer_x_postincrement_loop_range(instructions[3], instructions, {"loc_00cc": 0x00CC}) is None
