from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.analysis.asm_reachability import (
    _fallthrough_analysis_groups,
    analyze_asm_reachability,
    evaluate_translation_gate,
    instruction_form_signature,
)
from core.analysis.static_analyzer import ParsedInsn


def make_insn(addr: int, mnemonic: str) -> ParsedInsn:
    return ParsedInsn(
        line_no=1,
        addr=addr,
        addr_hex=f"0x{addr:04X}",
        mnemonic=mnemonic,
        ops_raw="",
        operands=(),
        comment="",
        func_name="fn",
        func_addr_hex=f"0x{addr:04X}",
        section=".text",
    )


def test_joins_adjacent_function_slices_after_fallthrough_instruction():
    left = [make_insn(0x0100, "lpm")]
    right = [make_insn(0x0102, "ld"), make_insn(0x0104, "ret")]
    groups = _fallthrough_analysis_groups({"0x0100": left, "0x0102": right}, {0x0100: 0x0102})
    assert [[item[1] for item in group] for group in groups] == [["0x0100", "0x0102"]]


def test_stage6a_register_pointer_is_resolved_across_fallthrough_boundary():
    fixture = ROOT_DIR / "tests" / "fixtures" / "stage6a_reset_slice.asm"
    assert fixture.exists(), "stage6a fixture should have been added by earlier reachability stage"
    report = analyze_asm_reachability(fixture.read_text(encoding="utf-8"), [0x00B8, 0x0226])
    assert report.resolved_indirect_access_counts["DDRB:read"] == 1
    assert report.resolved_indirect_access_counts["DDRB:write"] == 1
    assert report.unresolved_indirect_memory_accesses == 0
    edges = set(report.control_flow_edges)
    assert (0x00D2, 0x00CC, "branch-taken") in edges
    assert (0x011C, 0x011E, "skip-not-taken") in edges
    assert (0x011C, 0x0120, "skip-taken") in edges
    assert all(source in report.reachable_addresses and target in report.reachable_addresses for source, target, _kind in edges)
    intermediate = json.loads(report.to_intermediate_json())
    assert intermediate["format"] == "mcu-reconstruction-ide.avr-reachable-ir"
    assert intermediate["version"] == 1
    assert len(intermediate["instructions"]) == len(report.reachable_addresses)
    blocks = intermediate["basic_blocks"]
    block_instructions = [address for block in blocks for address in block["instructions"]]
    assert len(block_instructions) == len(set(block_instructions)) == len(report.reachable_addresses)
    assert len(blocks) < len(report.reachable_addresses)
    branch_block = next(block for block in blocks if "0x00D2" in block["instructions"])
    assert {successor["kind"] for successor in branch_block["successors"]} == {"branch-taken", "branch-not-taken"}
    loop = next(loop for loop in intermediate["natural_loops"] if loop["header"] == "B_00CE")
    assert loop["latch"] == "B_00CC"
    assert set(loop["body_blocks"]) == {"B_00CC", "B_00CE"}
    assert intermediate["scope_note"].startswith("Conservative reachable ASM slice")
    ir_by_address = {node["address"]: node for node in intermediate["instructions"]}
    assert ir_by_address["0x00B8"]["register_reads"] == []
    assert ir_by_address["0x00B8"]["register_writes"] == ["r1"]
    assert ir_by_address["0x00CC"]["register_reads"] == ["r1", "r26", "r27"]
    assert ir_by_address["0x00CC"]["register_writes"] == ["r26", "r27"]
    assert ir_by_address["0x00CC"]["external_sinks"] == ["r1"]
    assert ir_by_address["0x00D2"]["sreg_effects"]["reads"] == ["Z"]
    assert ir_by_address["0x00BA"]["sreg_effects"]["writes"] == ["C", "H", "I", "N", "S", "T", "V", "Z"]
    assert ir_by_address["0x0116"]["sreg_effects"]["reads"] == ["C", "H", "I", "N", "S", "T", "V", "Z"]
    assert ir_by_address["0x00E4"]["memory_effects"] == [{
        "space": "flash", "access": "read", "source": "Z pointer", "resolved": True, "address": "0x00B1"
    }]
    assert ir_by_address["0x036E"]["memory_effects"][0]["detail"] == "DDRB"
    assert ir_by_address["0x0372"]["memory_effects"][0]["access"] == "write"
    assert ir_by_address["0x00CC"]["memory_effects"][0]["address_range"] == ["0x0100", "0x0108"]
    requirement_mnemonics = {
        mnemonic
        for family in report.translation_requirement_counts.values()
        for mnemonic in family
    }
    assert requirement_mnemonics == set(report.mnemonic_counts)
    assert "review" not in report.translation_requirement_counts
    assert "control_flow" in report.translation_requirement_counts
    assert "arithmetic_flags" in report.translation_requirement_counts
    assert "memory" in report.translation_requirement_counts
    assert "sbis" in report.translation_requirement_counts["control_flow"]
    assert "sbis" in report.translation_requirement_counts["io_interrupts"]
    assert report.inferred_pointer_ranges[0x00CC] == "SRAM[0x0100..0x0108]:write (9 bytes)"
    for address in range(0x0100, 0x0109):
        assert report.sram_access_map[address]["write"] >= 1


def test_translation_gate_fails_closed_on_missing_forms_and_passes_only_declared_forms():
    fixture = ROOT_DIR / "tests" / "fixtures" / "stage6a_reset_slice.asm"
    assert fixture.exists()
    report = analyze_asm_reachability(fixture.read_text(encoding="utf-8"), [0x00B8, 0x0226])
    blocked = evaluate_translation_gate(report, {"ldi reg, imm"})
    assert not blocked.ready
    assert "st X+, reg" in blocked.unsupported_forms
    assert "brne label" in blocked.unsupported_forms
    complete = evaluate_translation_gate(report, set(blocked.required_forms))
    assert complete.ready
    assert complete.to_dict()["meaning"].startswith("Coverage gate only")
    assert all(record["sreg_effects"]["known"] for record in report.instruction_records)
    corrupted = copy.deepcopy(report)
    corrupted.instruction_records[0]["sreg_effects"]["known"] = False
    flag_blocked = evaluate_translation_gate(corrupted, set(complete.required_forms))
    assert not flag_blocked.ready
    assert flag_blocked.unknown_flag_semantics
    assert instruction_form_signature("ldd", ("r20", "Y+4")) == "ldd reg, Y+disp"


def test_does_not_join_across_unconditional_control_transfer():
    left = [make_insn(0x0100, "rjmp")]
    right = [make_insn(0x0102, "ld"), make_insn(0x0104, "ret")]
    groups = _fallthrough_analysis_groups({"0x0100": left, "0x0102": right}, {0x0100: 0x0102})
    assert [[item[1] for item in group] for group in groups] == [["0x0100"], ["0x0102"]]
