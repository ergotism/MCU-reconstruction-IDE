from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.analysis.avr_executor import AVRExecutionState
from core.analysis.avr_trace_compare import compare_trace_documents


def make_reference_from_model(model):
    return {
        "format": "avr-reference-trace-v1",
        "steps": [
            {
                "pc": step["pc_after"],
                "registers": list(step["registers_after"]),
                "sreg": step["sreg_after"],
                "sp": step["sp_after"],
                "memory_accesses": step["data_accesses"],
            }
            for step in model["steps"]
        ],
    }


def test_compare_matching_instruction_level_trace():
    state = AVRExecutionState(pc=0x0100, trace_enabled=True)
    state.step({"address": "0x0100", "mnemonic": "ldi", "operands": ["r16", "0x2a"], "size_bytes": 2, "successors": []})
    model = __import__("json").loads(state.trace_json())
    report = compare_trace_documents(model, make_reference_from_model(model))
    assert report["matched"]
    assert report["mismatches"] == []


def test_compare_reports_each_state_and_access_mismatch():
    state = AVRExecutionState(pc=0x0100, trace_enabled=True)
    state.step({"address": "0x0100", "mnemonic": "ldi", "operands": ["r16", "0x2a"], "size_bytes": 2, "successors": []})
    model = __import__("json").loads(state.trace_json())
    ref = make_reference_from_model(model)
    ref["steps"][0]["registers"][16] ^= 1
    ref["steps"][0]["memory_accesses"] = [{"kind": "write", "address": "0x0100", "value": 1}]
    result = compare_trace_documents(model, ref)
    assert not result["matched"]
    assert {m["field"] for m in result["mismatches"] if m["kind"] == "value_mismatch"} == {"registers_after", "data_accesses"}


def test_compare_requires_declared_reference_format():
    with pytest.raises(ValueError, match="avr-reference-trace-v1"):
        compare_trace_documents({"format": "mcu-reconstruction-ide.avr-subset-trace", "steps": []}, {"steps": []})
