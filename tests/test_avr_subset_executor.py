from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.analysis.avr_executor import AVRExecutionState, SUPPORTED_INSTRUCTION_FORMS
from core.analysis.asm_reachability import analyze_asm_reachability, evaluate_translation_gate, parse_flash_byte_map


def instruction(address: int, mnemonic: str, *operands: str, size: int = 2, successors=None):
    return {
        "address": f"0x{address:04X}",
        "mnemonic": mnemonic,
        "operands": list(operands),
        "size_bytes": size,
        "successors": successors or [],
    }


def test_stepper_executes_ldi_alu_and_sreg_flag_merge():
    state = AVRExecutionState(pc=0x0100)
    assert state.step(instruction(0x0100, "ldi", "r16", "0x7f")) == 0x0102
    assert state.step(instruction(0x0102, "ldi", "r17", "0x01")) == 0x0104
    state.step(instruction(0x0104, "add", "r16", "r17"))
    assert state.registers[16] == 0x80
    assert state.sreg & 0x04
    assert state.sreg & 0x08
    assert not (state.sreg & 0x10)


def test_stepper_executes_data_memory_postincrement_and_sreg_io_alias():
    state = AVRExecutionState(pc=0x0200)
    state.registers[26:28] = [0x00, 0x01]
    state.registers[5] = 0xA5
    state.step(instruction(0x0200, "st", "X+", "r5"))
    assert state.data.read(0x0100) == 0xA5
    assert state.registers[26:28] == [0x01, 0x01]
    state.step(instruction(0x0202, "in", "r6", "0x3f"))
    assert state.registers[6] == 0
    state.registers[7] = 0x80
    state.step(instruction(0x0204, "out", "0x3f", "r7"))
    assert state.sreg == 0x80 and state.data.read(0x5F) == 0x80


def test_trace_records_reads_of_architectural_io_aliases():
    state = AVRExecutionState(pc=0x0250, sp=0x01AB, sreg=0x55, trace_enabled=True)
    state.step(instruction(0x0250, "in", "r8", "0x3d"))
    accesses = state.trace[-1]["data_accesses"]
    assert {"kind": "read", "address": "0x005D", "value": 0xAB} in accesses
    state.pc = 0x0252
    state.step(instruction(0x0252, "in", "r9", "0x3f"))
    assert {"kind": "read", "address": "0x005F", "value": 0x55} in state.trace[-1]["data_accesses"]


def test_trace_captures_exact_io_and_bit_operation_accesses():
    state = AVRExecutionState(pc=0x0280, trace_enabled=True)
    state.registers[10] = 0x80
    state.step(instruction(0x0280, "out", "0x3f", "r10"))
    writes = state.trace[-1]["data_accesses"]
    assert writes == [{"kind": "write", "address": "0x005F", "value": 0x80}]
    state.pc = 0x0282
    state.data.bytes[0x0025] = 0x01
    state.step(instruction(0x0282, "sbis", "0x05", "0", successors=[
        {"to": "0x0284", "kind": "skip-not-taken"},
        {"to": "0x0286", "kind": "skip-taken"},
    ]))
    assert state.trace[-1]["data_accesses"] == [
        {"kind": "read", "address": "0x0025", "value": 0x01}
    ]
    state.pc = 0x0284
    state.step(instruction(0x0284, "sbi", "0x05", "2"))
    assert state.trace[-1]["data_accesses"] == [
        {"kind": "read", "address": "0x0025", "value": 0x01},
        {"kind": "write", "address": "0x0025", "value": 0x05},
    ]


def test_trace_labels_unmodeled_io_scope_without_claiming_equivalence():
    state = AVRExecutionState(pc=0x0290, trace_enabled=True)
    state.data.bytes[0x0025] = 0xA0
    state.step(instruction(0x0290, "in", "r11", "0x05"))
    exported = json.loads(state.trace_json())
    assert exported["evidence_class"] == "subset_execution_observation"
    assert exported["equivalence_proven"] is False
    assert exported["scope"]["unresolved_data_space_addresses"] == ["0x0025"]
    assert "device-specific peripheral side effects" in exported["scope"]["not_modeled"]


def test_stepper_call_ret_uses_word_pc_on_stack():
    state = AVRExecutionState(pc=0x0300, sp=0x0102)
    call = instruction(0x0300, "call", "target", size=4,
        successors=[{"to": "0x0400", "kind": "call"}, {"to": "0x0304", "kind": "return-site"}])
    assert state.step(call) == 0x0400
    assert state.sp == 0x0100
    assert state.data.read(0x0102) == 0x82
    assert state.data.read(0x0101) == 0x01
    assert state.step(instruction(0x0400, "ret")) == 0x0304
    assert state.sp == 0x0102


def test_stepper_uses_cfg_successors_for_branch_and_skip():
    state = AVRExecutionState(pc=0x0500, sreg=0x02)
    branch = instruction(0x0500, "breq", "target",
        successors=[{"to": "0x0600", "kind": "branch-taken"}, {"to": "0x0502", "kind": "branch-not-taken"}])
    assert state.step(branch) == 0x0600
    state.pc = 0x0700
    state.registers[8] = state.registers[9] = 0x33
    skip = instruction(0x0700, "cpse", "r8", "r9",
        successors=[{"to": "0x0702", "kind": "skip-not-taken"}, {"to": "0x0706", "kind": "skip-taken"}])
    assert state.step(skip) == 0x0706


def test_stage6a_form_gate_and_reset_clear_loop_execution():
    fixture = ROOT_DIR / "tests" / "fixtures" / "stage6a_reset_slice.asm"
    assert fixture.exists()
    raw_asm = fixture.read_text(encoding="utf-8")
    report = analyze_asm_reachability(raw_asm, [0x00B8, 0x0226])
    gate = evaluate_translation_gate(report, SUPPORTED_INSTRUCTION_FORMS)
    assert gate.ready
    assert not gate.unsupported_forms
    by_address = {int(node["address"], 16): node for node in report.instruction_records}
    state = AVRExecutionState(pc=0x00B8, flash=parse_flash_byte_map(raw_asm), trace_enabled=True)
    steps = 0
    while state.pc != 0x00D4 and steps < 100:
        node = by_address.get(state.pc)
        assert node is not None, f"no reachable IR node at 0x{state.pc:04X}"
        state.step(node)
        steps += 1
    assert state.pc == 0x00D4
    assert 0 < steps < 100
    assert (state.registers[26] | (state.registers[27] << 8)) == 0x0109
    assert list(state.data.bytes[0x0100:0x0109]) == [0] * 9
    exported = json.loads(state.trace_json())
    assert exported["format"] == "mcu-reconstruction-ide.avr-subset-trace"
    assert len(exported["steps"]) == steps
    writes = [access["address"] for step in exported["steps"] for access in step["data_accesses"]
              if access["kind"] == "write" and 0x0100 <= int(access["address"], 16) <= 0x0108]
    assert sorted(writes) == [f"0x{address:04X}" for address in range(0x0100, 0x0109)]


def test_bounded_runner_reports_stop_budget_and_missing_instruction():
    loop_state = AVRExecutionState(pc=0x0900)
    loop = instruction(0x0900, "rjmp", "here", successors=[{"to": "0x0900", "kind": "jump"}])
    result = loop_state.run_until({0x0900: loop}, stop_pcs=[], max_steps=3)
    assert result["status"] == "step_limit"
    assert result["executed_steps"] == 3
    assert result["end_pc"] == "0x0900"

    stopped = AVRExecutionState(pc=0x0900)
    result = stopped.run_until({}, stop_pcs=[0x0900], max_steps=1)
    assert result["status"] == "stop_pc_reached"
    assert result["executed_steps"] == 0

    absent = AVRExecutionState(pc=0x0900)
    result = absent.run_until({}, stop_pcs=[], max_steps=1)
    assert result["status"] == "missing_instruction"
    assert result["executed_steps"] == 0


def test_stepper_refuses_unimplemented_opcodes_and_inconsistent_pc():
    state = AVRExecutionState(pc=0x0800)
    with pytest.raises(NotImplementedError):
        state.step(instruction(0x0800, "xyz"))
    with pytest.raises(ValueError):
        state.step(instruction(0x0802, "nop"))
