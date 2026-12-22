"""Compare subset-stepper traces with independently normalized AVR simulator traces.

A reference trace must use the documented normalized per-step fields. This
module reports observed-state mismatches; a pass is not whole-firmware proof.
"""
from __future__ import annotations

from typing import Any, Mapping


_COMPARE_FIELDS = (
    ("pc_after", "pc"),
    ("registers_after", "registers"),
    ("sreg_after", "sreg"),
    ("sp_after", "sp"),
    ("data_accesses", "memory_accesses"),
)


def compare_trace_documents(model: Mapping[str, Any], reference: Mapping[str, Any]) -> dict[str, Any]:
    """Compare normalized step observations, returning all mismatches.

    Required reference document shape::

        {"format": "avr-reference-trace-v1", "steps": [{
          "pc": "0x....", "registers": [32 byte values], "sreg": byte,
          "sp": "0x....", "memory_accesses": [
            {"kind": "read|write", "address": "0x....", "value": byte}
          ]
        }]}

    Both sides must start from equivalent initial state and execute the same
    input path. The comparator intentionally does not infer time alignment,
    peripheral behavior, or instruction correspondence.
    """
    if model.get("format") != "mcu-reconstruction-ide.avr-subset-trace":
        raise ValueError("unexpected model trace format")
    if reference.get("format") != "avr-reference-trace-v1":
        raise ValueError("reference trace must use avr-reference-trace-v1")
    model_steps = model.get("steps")
    reference_steps = reference.get("steps")
    if not isinstance(model_steps, list) or not isinstance(reference_steps, list):
        raise ValueError("trace documents must contain a steps list")

    mismatches: list[dict[str, Any]] = []
    if len(model_steps) != len(reference_steps):
        mismatches.append({
            "kind": "step_count",
            "model": len(model_steps),
            "reference": len(reference_steps),
        })
    for index, (actual, expected) in enumerate(zip(model_steps, reference_steps)):
        for model_key, reference_key in _COMPARE_FIELDS:
            if model_key not in actual or reference_key not in expected:
                mismatches.append({
                    "kind": "missing_field", "step": index,
                    "model_field": model_key, "reference_field": reference_key,
                })
                continue
            left, right = actual[model_key], expected[reference_key]
            # Normalize hexadecimal strings case-insensitively, preserving all
            # other values exactly to keep accesses and register arrays strict.
            if model_key in {"pc_after", "sp_after"} and isinstance(left, str) and isinstance(right, str):
                left, right = left.lower(), right.lower()
            if left != right:
                mismatches.append({
                    "kind": "value_mismatch", "step": index,
                    "field": model_key, "model": left, "reference": right,
                })
    return {
        "format": "avr-trace-comparison-v1",
        "matched": not mismatches,
        "model_step_count": len(model_steps),
        "reference_step_count": len(reference_steps),
        "mismatches": mismatches,
        "scope_note": "Only normalized observed state is compared; this is not proof of whole-firmware equivalence.",
    }
