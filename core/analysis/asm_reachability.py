"""Conservative instruction-level reachability for textual AVR assembly.

This is an analysis aid, not a complete proof of runtime reachability. It uses
intra-function constant data-flow for adjacent ADIW/SBIW/CP/CPI-to-branch
patterns; other conditions remain conservative. Direct calls include the callee and, when
its body may return, the return-site. Interrupt-enable state is not inferred.
"""
from __future__ import annotations

import json
import re
from collections import Counter, deque
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

from core.analysis.analysis_db import AnalysisDB
from core.analysis.avr_hardware_defs import HardwareDefs, get_hardware_defs
from core.analysis.dataflow import (
    analyze_function_dataflow,
    avr_insn_rw,
    get_pair_const,
    is_cond_branch,
    parse_disp_operand,
    parse_imm,
    parse_ptr_operand,
    parse_reg,
    resolve_branch_target,
)
from core.analysis.static_analyzer import AnalysisContext, ParsedInsn, _parse_asm_into_context

_CALL_MNEMS = frozenset({"call", "rcall"})
_UNCOND_MNEMS = frozenset({"jmp", "rjmp"})
_SKIP_MNEMS = frozenset({"sbic", "sbis", "sbrc", "sbrs", "cpse"})
_STOP_MNEMS = frozenset({"ret", "reti", "ijmp", "eijmp"})
_INDIRECT_CALL_MNEMS = frozenset({"icall", "eicall"})

_FLAG_NEUTRAL_MNEMONICS = frozenset({
    "nop", "ldi", "mov", "movw", "swap", "lds", "sts", "ld", "st", "ldd", "std",
    "lpm", "elpm", "push", "pop", "call", "rcall", "ret", "rjmp", "jmp", "ijmp", "eijmp",
    "cpse", "sbis", "sbic", "sbrc", "sbrs", "sbi", "cbi", "in", "out",
})

_TRANSLATION_REQUIREMENT_FAMILIES = {
    "control_flow": _CALL_MNEMS | _UNCOND_MNEMS | _STOP_MNEMS | _INDIRECT_CALL_MNEMS | _SKIP_MNEMS,
    "memory": frozenset({"lds", "sts", "ld", "st", "ldd", "std", "lpm", "elpm"}),
    "io_interrupts": frozenset({"in", "out", "sbi", "cbi", "sbis", "sbic", "cli", "sei"}),
    "stack": frozenset({"push", "pop"}),
    "data_movement": frozenset({"ldi", "mov", "movw", "swap"}),
    "multiply": frozenset({"mul", "muls", "mulsu", "fmul", "fmuls", "fmulsu"}),
    "arithmetic_flags": frozenset({"add", "adc", "sub", "sbc", "subi", "sbci", "cp", "cpc", "cpi", "adiw", "sbiw", "and", "andi", "or", "ori", "eor", "com", "neg", "inc", "dec", "tst"}),
    "bit_shift_flags": frozenset({"lsl", "lsr", "asr", "rol", "ror", "bset", "bclr", "bst", "bld", "sbrc", "sbrs", "sec", "clc", "sen", "cln", "sev", "clv", "sez", "clz"}),
    "condition_flags": frozenset({"breq", "brne", "brcc", "brcs", "brlo", "brsh", "brmi", "brpl", "brvs", "brvc", "brlt", "brge"}),
}



_ENCODED_BYTES_RE = re.compile(r";\s*0x([0-9a-fA-F]+):\s*((?:[0-9a-fA-F]{2}(?:\s+|$)){2,4})(?=\s*(?:;|$))")
_DATA_DIRECTIVE_RE = re.compile(r"^\s*\.(byte|word)\s+(.+?)\s*;\s*0x([0-9a-fA-F]+):", re.IGNORECASE)


_ERASED_FILL_RE = re.compile(r"^\s*\.fill\s+(\d+), 1, 0xff\s*;\s*0x([0-9a-fA-F]+):")


def parse_flash_byte_map(raw_asm: str) -> Dict[int, int]:
    """Extract address-annotated bytes, including instructions and inline data."""
    result: Dict[int, int] = {}
    for line in (raw_asm or "").splitlines():
        # Стёртая flash в полном дампе — подавляющее большинство строк.
        if line.startswith("    .byte 0xff, 0xff  ; 0x"):
            address_text, colon, _ = line[26:].partition(":")
            if colon:
                address = int(address_text, 16)
                result[address] = result[address + 1] = 0xFF
                continue
        fill = _ERASED_FILL_RE.match(line)
        if fill:
            address = int(fill.group(2), 16)
            result.update(dict.fromkeys(range(address, address + int(fill.group(1))), 0xFF))
            continue
        encoded = _ENCODED_BYTES_RE.search(line)
        if encoded:
            address = int(encoded.group(1), 16)
            for offset, token in enumerate(encoded.group(2).split()):
                result[address + offset] = int(token, 16)
            continue
        data = _DATA_DIRECTIVE_RE.search(line)
        if not data:
            continue
        address = int(data.group(3), 16)
        width = 1 if data.group(1).lower() == "byte" else 2
        for item in data.group(2).split(","):
            value = parse_imm(item.strip())
            if value is None:
                continue
            for offset in range(width):
                result[address + offset] = (value >> (8 * offset)) & 0xFF
            address += width
    return result


def _infer_x_postincrement_loop_range(
    store: ParsedInsn, insns: list[ParsedInsn], label_to_addr: Dict[str, int]
) -> tuple[int, int] | None:
    """Recognize the narrow AVR idiom `st X+` followed by CPI/CPC/BREQ loop exit.

    Returns [start, stop) only if straight-line setup assigns a constant X and
    loop comparison uses that exact constant as the exclusive end pointer.
    """
    if store.mnemonic.lower() != "st" or len(store.operands) != 2 or store.operands[0].lower() != "x+":
        return None
    store_index = next((i for i, ins in enumerate(insns) if ins.addr == store.addr), None)
    if store_index is None:
        return None
    for branch_index in range(store_index + 1, min(len(insns), store_index + 7)):
        branch = insns[branch_index]
        if branch.mnemonic.lower() not in {"brne", "breq"}:
            continue
        target = resolve_branch_target(branch, label_to_addr)
        if target is None or target > store.addr:
            continue
        loop_start = next((i for i, ins in enumerate(insns) if ins.addr == target), None)
        # Keep this recognizer deliberately narrow: the loop target must be the
        # store itself, so no unmodelled instruction can alter X or the bound.
        if loop_start is None or loop_start != store_index:
            continue
        body = insns[store_index + 1:branch_index]
        if len(body) != 2 or body[0].mnemonic.lower() != "cpi" or body[1].mnemonic.lower() != "cpc":
            continue
        low_reg = parse_reg(body[-2].operands[0]) if len(body[-2].operands) == 2 else None
        high_reg = parse_reg(body[-1].operands[0]) if len(body[-1].operands) == 2 else None
        end_low = parse_imm(body[-2].operands[1]) if len(body[-2].operands) == 2 else None
        end_high_reg = parse_reg(body[-1].operands[1]) if len(body[-1].operands) == 2 else None
        if low_reg != 26 or high_reg != 27 or end_low is None or end_high_reg is None or end_high_reg in {26, 27}:
            continue
        # The branch must immediately follow the compare, and comparison order is bytewise X.
        if body[-2].addr + 2 != body[-1].addr or body[-1].addr + 2 != branch.addr:
            continue
        constants: Dict[int, int] = {}
        for ins in insns[:loop_start]:
            reads, writes, _ = avr_insn_rw(ins)
            for reg in writes:
                constants.pop(reg, None)
            if ins.mnemonic.lower() == "ldi" and len(ins.operands) == 2:
                reg, imm = parse_reg(ins.operands[0]), parse_imm(ins.operands[1])
                if reg is not None and imm is not None:
                    constants[reg] = imm & 0xFF
        if 26 not in constants or 27 not in constants or end_high_reg not in constants:
            continue
        start = constants[26] | (constants[27] << 8)
        stop = end_low | (constants[end_high_reg] << 8)
        length = stop - start
        if not (0 < length <= 256 and branch.mnemonic.lower() == "brne"):
            continue
        # Do not infer through another X write or a non-compare body operation.
        if any(ins.mnemonic.lower() in {"ldi", "mov", "movw", "adiw", "sbiw", "ld", "ldd"} and
               (any(parse_reg(op) in {26, 27} for op in ins.operands[:1]) or
                ins.mnemonic.lower() == "movw" and parse_reg(ins.operands[0]) == 26)
               for ins in body):
            continue
        return start, stop
    return None


def _avr_flag_effects(insn: ParsedInsn) -> Dict[str, List[str]]:
    """Return SREG flag dependencies/effects for common AVR operations, not flag values."""
    mnemonic = insn.mnemonic.lower()
    reads: Set[str] = set()
    writes: Set[str] = set()
    branch_reads = {
        "breq": "Z", "brne": "Z", "brcs": "C", "brlo": "C", "brcc": "C", "brsh": "C",
        "brmi": "N", "brpl": "N", "brvs": "V", "brvc": "V", "brlt": "S", "brge": "S",
    }
    if mnemonic in branch_reads:
        reads.add(branch_reads[mnemonic])
    if mnemonic in {"adc", "sbc", "sbci", "cpc"}:
        # Только вычитания продолжают цепочку флага Z; ADC читает лишь перенос.
        reads.update({"C"} if mnemonic == "adc" else {"C", "Z"})
        writes.update({"H", "S", "V", "N", "Z", "C"})
    elif mnemonic in {"add", "sub", "subi", "cp", "cpi"}:
        writes.update({"H", "S", "V", "N", "Z", "C"})
    elif mnemonic in {"adiw", "sbiw"}:
        writes.update({"S", "V", "N", "Z", "C"})
    elif mnemonic in {"and", "andi", "or", "ori", "eor", "tst"}:
        writes.update({"S", "V", "N", "Z"})
    elif mnemonic == "com":
        writes.update({"S", "V", "N", "Z", "C"})
    elif mnemonic in {"inc", "dec"}:
        writes.update({"S", "V", "N", "Z"})
    elif mnemonic in {"lsl", "lsr", "asr", "rol", "ror"}:
        writes.update({"S", "V", "N", "Z", "C"})
        if mnemonic in {"rol", "ror"}:
            reads.add("C")
    elif mnemonic in {"mul", "muls", "mulsu", "fmul", "fmuls", "fmulsu"}:
        writes.update({"Z", "C"})
    elif mnemonic == "bst":
        writes.add("T")
    elif mnemonic == "bld":
        reads.add("T")
    elif mnemonic in {"cli", "sei", "reti"}:
        writes.add("I")
    elif mnemonic in {"sec", "clc"}:
        writes.add("C")
    elif mnemonic in {"sen", "cln"}:
        writes.add("N")
    elif mnemonic in {"sev", "clv"}:
        writes.add("V")
    elif mnemonic in {"ses", "cls"}:
        writes.add("S")
    elif mnemonic in {"sez", "clz"}:
        writes.add("Z")
    elif mnemonic in {"seh", "clh"}:
        writes.add("H")
    elif mnemonic in {"set", "clt"}:
        writes.add("T")

    # IN/OUT address 0x3F is SREG on ATmega328P; LDS/STS use data address 0x5F.
    if mnemonic in {"in", "out"} and insn.operands and parse_imm(insn.operands[-1 if mnemonic == "in" else 0]) == 0x3F:
        (reads if mnemonic == "in" else writes).update({"H", "S", "V", "N", "Z", "C", "T", "I"})
    if mnemonic in {"lds", "sts"} and len(insn.operands) == 2 and parse_imm(insn.operands[1 if mnemonic == "lds" else 0]) == 0x5F:
        (reads if mnemonic == "lds" else writes).update({"H", "S", "V", "N", "Z", "C", "T", "I"})
    known = bool(reads or writes) or mnemonic in _FLAG_NEUTRAL_MNEMONICS
    return {"reads": sorted(reads), "writes": sorted(writes), "known": known}


def _fallthrough_analysis_groups(func_insns, next_address: Dict[int, int]):
    """Join adjacent parser function slices when execution can fall through their label boundary."""
    ordered = sorted(
        ((int(address, 16), address, insns) for address, insns in func_insns.items() if insns),
        key=lambda item: item[0],
    )
    groups = []
    stopping = {"ret", "reti", "jmp", "rjmp", "ijmp", "eijmp"}
    for item in ordered:
        if groups:
            previous = groups[-1][-1][2][-1]
            current_first = item[2][0]
            if (next_address.get(previous.addr) == current_first.addr
                    and previous.mnemonic.lower() not in stopping):
                groups[-1].append(item)
                continue
        groups.append([item])
    return groups


def _known_branch_taken(insn: ParsedInsn, insns, dataflow) -> bool | None:
    """Resolve common AVR branches after an adjacent, constant flag setter."""
    branch = insn.mnemonic.lower()
    supported = {
        "breq", "brne", "brcs", "brcc", "brlo", "brsh",
        "brmi", "brpl", "brvs", "brvc", "brlt", "brge",
    }
    if branch not in supported or dataflow is None or dataflow.simplified:
        return None
    index = next((i for i, item in enumerate(insns) if item.addr == insn.addr), None)
    if index is None or index == 0 or index >= len(dataflow.regs_before):
        return None
    previous = insns[index - 1]
    if previous.addr + 2 != insn.addr:
        return None  # the immediately previous one-word instruction must set SREG
    before = dataflow.regs_before[index - 1]
    setter = previous.mnemonic.lower()
    flags: Dict[str, bool] = {}

    def subtract_flags(left: int, right: int) -> Dict[str, bool]:
        result = (left - right) & 0xFF
        d7, r7, q7 = (left >> 7) & 1, (right >> 7) & 1, (result >> 7) & 1
        negative = bool(q7)
        overflow = bool((d7 and not r7 and not q7) or (not d7 and r7 and q7))
        return {
            "Z": result == 0,
            "C": left < right,
            "N": negative,
            "V": overflow,
            "S": negative ^ overflow,
        }

    if setter in {"adiw", "sbiw"} and len(previous.operands) == 2:
        low = parse_reg(previous.operands[0])
        amount = parse_imm(previous.operands[1])
        if low is None or low % 2 or amount is None or low + 1 >= 32:
            return None
        if before[low] < 0 or before[low + 1] < 0:
            return None
        old = before[low] | (before[low + 1] << 8)
        result = (old + amount) & 0xFFFF if setter == "adiw" else (old - amount) & 0xFFFF
        old15, new15 = (old >> 15) & 1, (result >> 15) & 1
        negative = bool(new15)
        if setter == "adiw":
            overflow = bool(not old15 and new15)
            carry = bool(old15 and not new15)
        else:
            overflow = bool(old15 and not new15)
            carry = bool(new15 and not old15)
        flags = {"Z": result == 0, "C": carry, "N": negative, "V": overflow, "S": negative ^ overflow}
    elif setter in {"cp", "sub"} and len(previous.operands) == 2:
        left, right = (parse_reg(op) for op in previous.operands)
        if left is None or right is None or before[left] < 0 or before[right] < 0:
            return None
        flags = subtract_flags(before[left], before[right])
    elif setter in {"cpi", "subi"} and len(previous.operands) == 2:
        left, immediate = parse_reg(previous.operands[0]), parse_imm(previous.operands[1])
        if left is None or immediate is None or before[left] < 0:
            return None
        flags = subtract_flags(before[left], immediate & 0xFF)
    elif setter in {"and", "or", "eor"} and len(previous.operands) == 2:
        left, right = (parse_reg(op) for op in previous.operands)
        if left is None or right is None or before[left] < 0 or before[right] < 0:
            return None
        a, b = before[left], before[right]
        result = (a & b) if setter == "and" else (a | b) if setter == "or" else (a ^ b)
        negative = bool(result & 0x80)
        flags = {"Z": (result & 0xFF) == 0, "N": negative, "V": False, "S": negative}
    elif setter in {"andi", "ori"} and len(previous.operands) == 2:
        left, immediate = parse_reg(previous.operands[0]), parse_imm(previous.operands[1])
        if left is None or immediate is None or before[left] < 0:
            return None
        a, b = before[left], immediate & 0xFF
        result = (a & b) if setter == "andi" else (a | b)
        negative = bool(result & 0x80)
        flags = {"Z": (result & 0xFF) == 0, "N": negative, "V": False, "S": negative}
    elif setter in {"inc", "dec"} and len(previous.operands) == 1:
        reg = parse_reg(previous.operands[0])
        if reg is None or before[reg] < 0:
            return None
        result = (before[reg] + 1) & 0xFF if setter == "inc" else (before[reg] - 1) & 0xFF
        negative = bool(result & 0x80)
        overflow = result == (0x80 if setter == "inc" else 0x7F)
        flags = {"Z": result == 0, "N": negative, "V": overflow, "S": negative ^ overflow}
    elif setter == "com" and len(previous.operands) == 1:
        reg = parse_reg(previous.operands[0])
        if reg is None or before[reg] < 0:
            return None
        result = (~before[reg]) & 0xFF
        negative = bool(result & 0x80)
        flags = {"Z": result == 0, "N": negative, "V": False, "S": negative, "C": True}
    elif setter == "neg" and len(previous.operands) == 1:
        reg = parse_reg(previous.operands[0])
        if reg is None or before[reg] < 0:
            return None
        result = (-before[reg]) & 0xFF
        negative = bool(result & 0x80)
        overflow = result == 0x80
        flags = {"Z": result == 0, "N": negative, "V": overflow, "S": negative ^ overflow, "C": result != 0}
    else:
        return None

    flag_for_branch = {
        "breq": "Z", "brne": "Z", "brcs": "C", "brlo": "C",
        "brcc": "C", "brsh": "C", "brmi": "N", "brpl": "N",
        "brvs": "V", "brvc": "V", "brlt": "S", "brge": "S",
    }[branch]
    if flag_for_branch not in flags:
        return None
    value = flags[flag_for_branch]
    return not value if branch in {"brne", "brcc", "brsh", "brpl", "brvc", "brge"} else value


@dataclass
class TranslationGateResult:
    """Fail-closed coverage result for a proposed instruction-form backend."""

    ready: bool
    required_forms: Dict[str, List[str]] = field(default_factory=dict)
    unsupported_forms: Dict[str, List[str]] = field(default_factory=dict)
    unresolved_transfers: Dict[str, str] = field(default_factory=dict)
    unresolved_memory: Dict[str, List[str]] = field(default_factory=dict)
    unknown_flag_semantics: List[str] = field(default_factory=list)
    truncated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ready": self.ready,
            "meaning": "Coverage gate only; passing does not prove semantic equivalence.",
            "required_forms": self.required_forms,
            "unsupported_forms": self.unsupported_forms,
            "unresolved_transfers": self.unresolved_transfers,
            "unresolved_memory": self.unresolved_memory,
            "unknown_flag_semantics": self.unknown_flag_semantics,
            "truncated": self.truncated,
        }


@dataclass
class AsmReachabilityReport:
    """Conservative reachable instruction addresses and unresolved transfers."""

    entry_addresses: Set[int] = field(default_factory=set)
    reachable_addresses: Set[int] = field(default_factory=set)
    reachable_function_entries: Set[int] = field(default_factory=set)
    control_flow_edges: List[Tuple[int, int, str]] = field(default_factory=list)
    function_names: Dict[int, str] = field(default_factory=dict)
    instruction_records: List[Dict[str, Any]] = field(default_factory=list)
    basic_blocks: List[Dict[str, Any]] = field(default_factory=list)
    natural_loops: List[Dict[str, Any]] = field(default_factory=list)
    resolved_branches: Dict[int, str] = field(default_factory=dict)
    nonreturning_calls: Dict[int, int] = field(default_factory=dict)
    mnemonic_counts: Dict[str, int] = field(default_factory=dict)
    translation_requirement_counts: Dict[str, Dict[str, int]] = field(default_factory=dict)
    peripheral_access_counts: Dict[str, int] = field(default_factory=dict)
    sram_access_counts: Dict[int, int] = field(default_factory=dict)
    sram_access_map: Dict[int, Dict[str, int]] = field(default_factory=dict)
    resolved_indirect_access_counts: Dict[str, int] = field(default_factory=dict)
    indirect_memory_accesses: int = 0
    unresolved_indirect_memory_accesses: int = 0
    unresolved_indirect_access_details: Dict[int, str] = field(default_factory=dict)
    inferred_pointer_ranges: Dict[int, str] = field(default_factory=dict)
    unresolved_transfers: Dict[int, str] = field(default_factory=dict)
    truncated: bool = False

    def to_intermediate_dict(self) -> Dict[str, Any]:
        """Serialize a deterministic CFG-oriented IR; this is not generated C++ or proof of equivalence."""
        return {
            "format": "mcu-reconstruction-ide.avr-reachable-ir",
            "version": 1,
            "scope_note": "Conservative reachable ASM slice only; not a complete translation or equivalence proof.",
            "truncated": self.truncated,
            "entries": [f"0x{address:04X}" for address in sorted(self.entry_addresses)],
            "instructions": self.instruction_records,
            "basic_blocks": self.basic_blocks,
            "natural_loops": self.natural_loops,
            "edges": [
                {"from": f"0x{source:04X}", "to": f"0x{target:04X}", "kind": kind}
                for source, target, kind in self.control_flow_edges
            ],
            "unresolved_transfers": {
                f"0x{address:04X}": mnemonic
                for address, mnemonic in sorted(self.unresolved_transfers.items())
            },
            "unresolved_indirect_accesses": {
                f"0x{address:04X}": detail
                for address, detail in sorted(self.unresolved_indirect_access_details.items())
            },
        }

    def to_intermediate_json(self) -> str:
        return json.dumps(self.to_intermediate_dict(), ensure_ascii=False, indent=2, sort_keys=True)


def instruction_form_signature(mnemonic: str, operands: Iterable[str]) -> str:
    """Normalize an AVR instruction to an emitter-facing form signature."""
    normalized = []
    for operand in operands:
        token = operand.strip()
        pointer = parse_ptr_operand(token)
        if pointer is not None:
            low, mode = pointer
            name = {26: "X", 28: "Y", 30: "Z"}.get(low, "ptr")
            normalized.append(f"{name}+" if mode == "+" else f"-{name}" if mode == "-" else name)
            continue
        displaced = parse_disp_operand(token)
        if displaced is not None:
            low, _offset = displaced
            name = {26: "X", 28: "Y", 30: "Z"}.get(low, "ptr")
            normalized.append(f"{name}+disp")
            continue
        if parse_reg(token) is not None:
            normalized.append("reg")
        elif parse_imm(token) is not None:
            normalized.append("imm")
        else:
            normalized.append("label")
    return mnemonic.lower() + (" " + ", ".join(normalized) if normalized else "")


def evaluate_translation_gate(
    report: AsmReachabilityReport, supported_forms: Set[str]
) -> TranslationGateResult:
    """Fail closed unless every reachable operand form and address transfer is accounted for."""
    required: Dict[str, List[str]] = {}
    unresolved_memory: Dict[str, List[str]] = {}
    unknown_flag_semantics: List[str] = []
    for record in report.instruction_records:
        address = record["address"]
        form = instruction_form_signature(record["mnemonic"], record["operands"])
        required.setdefault(form, []).append(address)
        if not record.get("sreg_effects", {}).get("known", False):
            unknown_flag_semantics.append(address)
        for effect in record.get("memory_effects", []):
            if not effect.get("resolved", False):
                unresolved_memory.setdefault(address, []).append(effect.get("detail", "unresolved memory effect"))
    missing = {form: addresses for form, addresses in sorted(required.items()) if form not in supported_forms}
    unresolved_transfers = {f"0x{address:04X}": mnemonic for address, mnemonic in sorted(report.unresolved_transfers.items())}
    ready = not report.truncated and not missing and not unresolved_transfers and not unresolved_memory and not unknown_flag_semantics
    return TranslationGateResult(
        ready=ready,
        required_forms={form: sorted(addresses) for form, addresses in sorted(required.items())},
        unsupported_forms=missing,
        unresolved_transfers=unresolved_transfers,
        unresolved_memory={address: sorted(set(details)) for address, details in sorted(unresolved_memory.items())},
        unknown_flag_semantics=sorted(unknown_flag_semantics),
        truncated=report.truncated,
    )


def _derive_basic_blocks(
    records: List[Dict[str, Any]], edges: List[Tuple[int, int, str]], entries: Set[int], function_entries: Set[int]
) -> List[Dict[str, Any]]:
    """Partition reachable instruction records at every CFG leader/terminator."""
    if not records:
        return []
    by_address = {int(record["address"], 16): record for record in records}
    outgoing: Dict[int, List[Tuple[int, str]]] = {}
    for source, target, kind in edges:
        outgoing.setdefault(source, []).append((target, kind))
    leaders = set(entries) | set(function_entries)
    leaders.update(target for _source, target, kind in edges if kind != "fallthrough")
    terminators = _STOP_MNEMS | _UNCOND_MNEMS | _CALL_MNEMS | _INDIRECT_CALL_MNEMS | _SKIP_MNEMS
    for address, record in by_address.items():
        flows = outgoing.get(address, [])
        if record["mnemonic"] in terminators or is_cond_branch(record["mnemonic"]) or any(kind != "fallthrough" for _target, kind in flows):
            following = address + int(record["size_bytes"])
            if following in by_address:
                leaders.add(following)
    blocks: List[List[int]] = []
    current: List[int] = []
    for address in sorted(by_address):
        previous = current[-1] if current else None
        can_continue = (
            previous is not None
            and address not in leaders
            and previous + int(by_address[previous]["size_bytes"]) == address
            and outgoing.get(previous) == [(address, "fallthrough")]
        )
        if not can_continue:
            if current:
                blocks.append(current)
            current = [address]
        else:
            current.append(address)
    if current:
        blocks.append(current)
    block_id_by_address = {address: f"B_{block[0]:04X}" for block in blocks for address in block}
    result = []
    for block in blocks:
        start = block[0]
        last = block[-1]
        successors = sorted({
            (block_id_by_address[target], kind)
            for target, kind in outgoing.get(last, [])
            if target in block_id_by_address
        })
        for address in block:
            by_address[address]["basic_block"] = f"B_{start:04X}"
        result.append({
            "id": f"B_{start:04X}",
            "start": f"0x{start:04X}",
            "end": f"0x{last:04X}",
            "instructions": [f"0x{address:04X}" for address in block],
            "successors": [{"block": block_id, "kind": kind} for block_id, kind in successors],
        })
    return result


def _find_natural_loops(
    blocks: List[Dict[str, Any]], edges: List[Tuple[int, int, str]],
    entries: Set[int], function_entries: Set[int],
) -> List[Dict[str, Any]]:
    """Find dominator-backed natural loops in the interprocedural CFG with call edges excluded."""
    if not blocks:
        return []
    block_by_id = {block["id"]: block for block in blocks}
    block_by_start = {int(block["start"], 16): block["id"] for block in blocks}
    block_by_instruction = {
        int(address, 16): block["id"]
        for block in blocks
        for address in block["instructions"]
    }
    roots = {
        block_by_start[address]
        for address in entries | function_entries
        if address in block_by_start
    }
    if not roots:
        roots = {blocks[0]["id"]}
    successors: Dict[str, Set[str]] = {block_id: set() for block_id in block_by_id}
    predecessors: Dict[str, Set[str]] = {block_id: set() for block_id in block_by_id}
    edge_kinds: Dict[Tuple[str, str], Set[str]] = {}
    for source, target, kind in edges:
        if kind == "call":
            continue  # a call target is another function root, not a local CFG successor
        source_record_block = block_by_instruction.get(source)
        target_block = block_by_instruction.get(target)
        if source_record_block is None or target_block is None:
            continue
        if int(block_by_id[source_record_block]["end"], 16) != source:
            continue  # instruction-to-instruction edge internal to a basic block
        successors[source_record_block].add(target_block)
        predecessors[target_block].add(source_record_block)
        edge_kinds.setdefault((source_record_block, target_block), set()).add(kind)
    all_nodes = set(block_by_id)
    dominators = {node: ({node} if node in roots else set(all_nodes)) for node in all_nodes}
    changed = True
    while changed:
        changed = False
        for node in sorted(all_nodes - roots):
            preds = predecessors[node]
            if not preds:
                new_dom = {node}
            else:
                common = set(all_nodes)
                for pred in preds:
                    common.intersection_update(dominators[pred])
                new_dom = common | {node}
            if new_dom != dominators[node]:
                dominators[node] = new_dom
                changed = True
    loops = []
    for tail in sorted(all_nodes):
        for header in sorted(successors[tail]):
            if header not in dominators[tail]:
                continue
            body = {header, tail}
            work = [tail]
            while work:
                node = work.pop()
                for pred in predecessors[node]:
                    if pred not in body:
                        body.add(pred)
                        if pred != header:
                            work.append(pred)
            kinds = sorted(edge_kinds.get((tail, header), set()))
            loops.append({
                "header": header,
                "latch": tail,
                "backedge_kinds": kinds,
                "body_blocks": sorted(body),
                "classification": "natural-loop-candidate",
            })
    return sorted(loops, key=lambda loop: (loop["header"], loop["latch"]))


@lru_cache(maxsize=1)
def parsed_listing(raw_asm: str, mcu_type: str, f_cpu: int) -> Tuple[AnalysisContext, Dict[int, int]]:
    """Разбор листинга и байты flash. Результат общий: его только читают.

    IR обходит один и тот же ASM несколько раз, а в полном дампе Mega больше
    ста тысяч строк.
    """
    db = AnalysisDB(mcu_type=mcu_type, architecture="avr")
    hardware_defs = get_hardware_defs(mcu_type) or HardwareDefs(mcu_type=mcu_type)
    ctx = AnalysisContext(raw_asm=raw_asm, db=db, mcu_type=mcu_type, architecture="avr",
                          f_cpu=f_cpu, hw_defs=hardware_defs)
    if raw_asm.strip():
        _parse_asm_into_context(ctx)
    return ctx, parse_flash_byte_map(raw_asm)


class _ListingIndex(NamedTuple):
    """Всё, что не зависит от точек входа. Общее для обходов: только для чтения."""

    ctx: AnalysisContext
    flash_bytes: Dict[int, int]
    by_address: Dict[int, ParsedInsn]
    next_address: Dict[int, int]
    labels: Dict[str, int]
    fn_by_address: Dict[int, tuple]  # адрес -> (имя, инструкции группы, поток данных)


@lru_cache(maxsize=1)
def _listing_index(raw_asm: str, mcu_type: str, f_cpu: int) -> _ListingIndex:
    ctx, flash_bytes = parsed_listing(raw_asm, mcu_type, f_cpu)
    by_address: Dict[int, ParsedInsn] = {}
    for insns in ctx.func_insns.values():
        for insn in insns:
            by_address.setdefault(int(insn.addr), insn)
    # Код до первой функциональной метки (например, таблица векторов без `sub_0000:`).
    for insn in ctx.instructions:
        if not insn.is_raw:
            by_address.setdefault(int(insn.addr), insn)
    ordered = sorted(by_address)
    # Only allow linear fall-through between adjacent AVR instructions. A bare
    # "next item in sorted disassembly" edge could otherwise jump across a gap
    # into unrelated code or data.
    next_address = {}
    for index, address in enumerate(ordered[:-1]):
        candidate = ordered[index + 1]
        distance = candidate - address
        if distance in (2, 4):  # AVR instruction width: one or two words
            next_address[address] = candidate
    labels = {
        label: int(address, 16)
        for label, address in ctx.label_to_addr.items()
        if isinstance(address, str) and address.lower().startswith("0x")
    }
    fn_by_address: Dict[int, tuple[str, list[ParsedInsn], object]] = {}
    for group in _fallthrough_analysis_groups(ctx.func_insns, next_address):
        fn_addr = group[0][1]
        insns = [insn for _addr, _name, part in group for insn in part]
        df = analyze_function_dataflow(fn_addr, insns, labels, flash_bytes=flash_bytes)
        for _start, name, part in group:
            for insn in part:
                fn_by_address[int(insn.addr)] = (name, insns, df)
    return _ListingIndex(ctx, flash_bytes, by_address, next_address, labels, fn_by_address)


def analyze_asm_reachability(
    raw_asm: str,
    entry_addresses: Iterable[int | str],
    *,
    mcu_type: str = "atmega328p",
    f_cpu: int = 16_000_000,
    max_instructions: int = 100_000,
    prune_constant_branches: bool = True,
    table_targets: Optional[Mapping[int, Sequence[int]]] = None,
    table_jumps: Iterable[int] = (),
) -> AsmReachabilityReport:
    """Walk a conservative instruction CFG from one or more byte-address roots.

    Direct calls include the callee and include the return-site only if a
    conservative body walk finds a possible RET. Adjacent constant ADIW/SBIW/CP/CPI
    flag-setting instructions resolve supported BREQ/BRNE/BRCS/BRCC branches; other
    conditional branches take both paths. Indirect jumps are recorded and stop
    that path. Entry points are
    instruction addresses, not function names; pass the RESET handler address,
    not zero, when the vector table itself should not be traversed as code.
    With ``prune_constant_branches=False`` every conditional branch keeps both
    paths (needed to translate code instruction by instruction).
    Jump tables found statically (``avr_jump_tables``) are passed as
    ``table_targets`` (instruction -> extra targets: a ``switch`` or a
    constructor call) and ``table_jumps`` (their ``ijmp``/``eijmp``, which are
    then not reported as unresolved).
    """
    table_targets = dict(table_targets or {})
    table_jumps = set(table_jumps)
    report = AsmReachabilityReport()
    listing = _listing_index(raw_asm or "", mcu_type, int(f_cpu))
    ctx, flash_bytes, by_address, next_address, labels, fn_by_address = listing
    if not by_address:
        return report

    fn_by_int = {int(address, 16): (address, insns) for address, insns in ctx.func_insns.items()}
    preserve_cache: Dict[tuple[int, frozenset[int]], bool] = {}

    def preserves_through_callee(target: int, regs: frozenset[int], stack: frozenset[int] = frozenset()) -> bool:
        key = (target, regs)
        if key in preserve_cache:
            return preserve_cache[key]
        entry = fn_by_int.get(target)
        if entry is None or target in stack:
            return False
        _name, callee_insns = entry
        next_stack = stack | {target}
        for item in callee_insns:
            _reads, writes, _sinks = avr_insn_rw(item)
            if writes & regs:
                preserve_cache[key] = False
                return False
            if item.mnemonic.lower() in _INDIRECT_CALL_MNEMS:
                preserve_cache[key] = False
                return False
            if item.mnemonic.lower() in _CALL_MNEMS:
                nested = resolve_branch_target(item, labels)
                if nested is None or not preserves_through_callee(nested, regs, next_stack):
                    preserve_cache[key] = False
                    return False
        preserve_cache[key] = True
        return True

    def caller_callees_preserve(fn_addr: str, regs: frozenset[int]) -> bool:
        for item in ctx.func_insns.get(fn_addr, []):
            if item.mnemonic.lower() in _INDIRECT_CALL_MNEMS:
                return False
            if item.mnemonic.lower() in _CALL_MNEMS:
                target = resolve_branch_target(item, labels)
                if target is None or not preserves_through_callee(target, regs):
                    return False
        return True

    branch_proofs: Dict[int, str] = {}

    # Все способы попасть на адрес, кроме последовательного выполнения.
    jump_sources: Dict[int, List[Tuple[int, str]]] = {}
    for item in by_address.values():
        mnem = item.mnemonic.lower()
        if mnem in _CALL_MNEMS or mnem in _UNCOND_MNEMS or is_cond_branch(mnem):
            target = resolve_branch_target(item, labels)
            if target is not None:
                jump_sources.setdefault(target, []).append((item.addr, mnem))
        elif mnem in _SKIP_MNEMS:
            skipped = next_address.get(item.addr)
            landing = next_address.get(skipped) if skipped is not None else None
            if landing is not None:
                jump_sources.setdefault(landing, []).append((item.addr, mnem))

    # Ветви, для которых доказательство оказалось неверным: есть достижимый боковой вход.
    blocked_branches: Set[int] = set()

    def has_reachable_side_entry(address: int, reachable: Set[int]) -> bool:
        """Можно ли прийти к ветви так, что флаги и константы будут другими."""
        if address in roots or any(source in reachable for source, _ in jump_sources.get(address, ())):
            return True
        _fn_addr, insns, _df = fn_by_address[address]
        members = {item.addr for item in insns}
        return any(
            source in reachable and (source not in members or mnem in _CALL_MNEMS)
            for item in insns[1:]
            for source, mnem in jump_sources.get(item.addr, ())
        )

    def known_branch(address: int) -> bool | None:
        entry = fn_by_address.get(address)
        if not prune_constant_branches or entry is None or address in blocked_branches:
            return None
        fn_addr, insns, df = entry
        if not caller_callees_preserve(fn_addr, frozenset({28, 29})):
            return None
        branch_insn = by_address[address]
        index = next((i for i, item in enumerate(insns) if item.addr == address), None)
        if index is not None and index > 0:
            setter = insns[index - 1]
            dependencies = {
                reg for operand in setter.operands
                if (reg := parse_reg(operand)) is not None
            }
            if dependencies and not caller_callees_preserve(fn_addr, frozenset(dependencies)):
                return None
        decision = _known_branch_taken(branch_insn, insns, df)
        if decision is not None and index is not None and index > 0:
            setter = insns[index - 1]
            branch_proofs[address] = (
                f"{branch_insn.mnemonic.upper()} {'taken' if decision else 'not taken'}; "
                f"preceded by {setter.mnemonic.upper()} {setter.ops_raw} at 0x{setter.addr:04X}"
            )
        return decision

    roots: Set[int] = set()

    # A direct callee's return-site is reachable only if its body may return.
    # Nested calls are optimistically assumed to return, which is conservative.
    may_return_cache: Dict[int, bool] = {}

    def may_return(start: int) -> bool:
        if start in may_return_cache:
            return may_return_cache[start]
        seen: Set[int] = set()
        queue = deque([start])
        while queue:
            pc = queue.popleft()
            if pc in seen or pc not in by_address:
                continue
            seen.add(pc)
            item = by_address[pc]
            mnemonic = item.mnemonic.lower()
            fallthrough = next_address.get(pc)
            if mnemonic not in _CALL_MNEMS:  # ветви switch — часть тела функции
                queue.extend(table_targets.get(pc, ()))
            if mnemonic in {"ret", "reti"}:
                may_return_cache[start] = True
                return True
            if mnemonic in {"ijmp", "eijmp"}:
                if pc not in table_jumps:  # хвостовой вызов по указателю может вернуться
                    may_return_cache[start] = True
                    return True
                continue
            if mnemonic in _UNCOND_MNEMS:
                target = resolve_branch_target(item, labels)
                if target in by_address:
                    queue.append(target)
                continue
            if mnemonic in _CALL_MNEMS or mnemonic in _INDIRECT_CALL_MNEMS:
                # Do not recursively inspect nested callees here; if this
                # function reaches its continuation, it may return.
                if fallthrough is not None:
                    queue.append(fallthrough)
                continue
            if is_cond_branch(mnemonic):
                decision = known_branch(pc)
                target = resolve_branch_target(item, labels)
                if decision is not False and target in by_address:
                    queue.append(target)
                if decision is not True and fallthrough is not None:
                    queue.append(fallthrough)
                continue
            if mnemonic in _SKIP_MNEMS:
                if fallthrough is not None:
                    queue.append(fallthrough)
                    skip_end = next_address.get(fallthrough)
                    if skip_end is not None:
                        queue.append(skip_end)
                continue
            if fallthrough is not None:
                queue.append(fallthrough)
        may_return_cache[start] = False
        return False

    for entry in entry_addresses:
        try:
            root = int(entry, 0) if isinstance(entry, str) else int(entry)
        except (TypeError, ValueError):
            continue
        if root in by_address:
            roots.add(root)
    report.entry_addresses = set(roots)

    def walk() -> Set[Tuple[int, int, str]]:
        report.reachable_addresses.clear()
        report.unresolved_transfers.clear()
        report.nonreturning_calls.clear()
        report.truncated = False
        may_return_cache.clear()
        branch_proofs.clear()
        pending = deque(roots)
        control_flow_edges: Set[Tuple[int, int, str]] = set()

        def queue_edge(source: int, target: int | None, kind: str) -> None:
            if target is None or target not in by_address:
                return
            control_flow_edges.add((source, target, kind))
            pending.append(target)

        while pending:
            address = pending.popleft()
            if address in report.reachable_addresses or address not in by_address:
                continue
            if len(report.reachable_addresses) >= max_instructions:
                report.truncated = True
                break
            report.reachable_addresses.add(address)
            insn = by_address[address]
            mnemonic = insn.mnemonic.lower()
            fallthrough = next_address.get(address)

            if mnemonic not in _CALL_MNEMS:
                for target in table_targets.get(address, ()):
                    queue_edge(address, target, "table-jump")
            if mnemonic in _STOP_MNEMS:
                if mnemonic in {"ijmp", "eijmp"} and address not in table_jumps:
                    report.unresolved_transfers[address] = mnemonic
                continue
            if mnemonic in _UNCOND_MNEMS:
                target = resolve_branch_target(insn, labels)
                if target in by_address:
                    queue_edge(address, target, "jump")
                else:
                    report.unresolved_transfers[address] = mnemonic
                continue
            if mnemonic in _CALL_MNEMS:
                target = resolve_branch_target(insn, labels)
                if target in by_address:
                    queue_edge(address, target, "call")
                    constructors = table_targets.get(address, ())
                    for constructor in constructors:  # __do_global_ctors вызывает их из __tablejump2__
                        queue_edge(address, constructor, "call")
                    if may_return(target) or any(may_return(c) for c in constructors):
                        if fallthrough is not None:
                            queue_edge(address, fallthrough, "return-site")
                    else:
                        report.nonreturning_calls[address] = target
                else:
                    report.unresolved_transfers[address] = mnemonic
                    # Unknown target: do not assume it is non-returning.
                    if fallthrough is not None:
                        queue_edge(address, fallthrough, "unknown-call-return-site")
                continue
            if mnemonic in _INDIRECT_CALL_MNEMS:
                report.unresolved_transfers[address] = mnemonic
                if fallthrough is not None:
                    queue_edge(address, fallthrough, "indirect-call-return-site")
                continue
            if is_cond_branch(mnemonic):
                decision = known_branch(address)
                target = resolve_branch_target(insn, labels)
                if decision is not False:
                    if target in by_address:
                        queue_edge(address, target, "branch-taken")
                    else:
                        report.unresolved_transfers[address] = mnemonic
                if decision is not True and fallthrough is not None:
                    queue_edge(address, fallthrough, "branch-not-taken")
                continue
            if mnemonic in _SKIP_MNEMS:
                if fallthrough is not None:
                    queue_edge(address, fallthrough, "skip-not-taken")
                    skipped_instruction_end = next_address.get(fallthrough)
                    if skipped_instruction_end is not None:
                        queue_edge(address, skipped_instruction_end, "skip-taken")
                continue
            if fallthrough is not None:
                queue_edge(address, fallthrough, "fallthrough")

        return control_flow_edges

    # Наименьшая неподвижная точка: разрешаем ветви, пока достижимый код не
    # обнаружит обходного пути к ним. Множество запрещённых ветвей только растёт.
    while True:
        control_flow_edges = walk()
        invalid = {
            address for address in branch_proofs
            if has_reachable_side_entry(address, report.reachable_addresses)
        }
        if invalid <= blocked_branches:
            break
        blocked_branches |= invalid

    report.control_flow_edges = sorted(control_flow_edges)
    edge_map: Dict[int, List[Dict[str, str]]] = {}
    for source, target, kind in report.control_flow_edges:
        edge_map.setdefault(source, []).append({"to": f"0x{target:04X}", "kind": kind})
    two_word_mnemonics = {"call", "jmp", "lds", "sts"}

    def syntactic_target(item: ParsedInsn) -> str | None:
        """Цель перехода из операнда, даже если ребро CFG отсечено доказательством."""
        mnemonic = item.mnemonic.lower()
        if not (mnemonic in _CALL_MNEMS or mnemonic in _UNCOND_MNEMS or is_cond_branch(mnemonic)):
            return None
        target = resolve_branch_target(item, labels)
        return None if target is None else f"0x{target:04X}"

    for address in sorted(report.reachable_addresses):
        item = by_address[address]
        size_bytes = 4 if item.mnemonic.lower() in two_word_mnemonics else 2
        encoded = [flash_bytes.get(byte_address) for byte_address in range(address, address + size_bytes)]
        reads, writes, sinks = avr_insn_rw(item)
        report.instruction_records.append({
            "address": f"0x{address:04X}",
            "mnemonic": item.mnemonic.lower(),
            "operands": list(item.operands),
            "register_reads": [f"r{reg}" for reg in sorted(reads)],
            "register_writes": [f"r{reg}" for reg in sorted(writes)],
            "external_sinks": [f"r{reg}" for reg in sorted(sinks)],
            "sreg_effects": _avr_flag_effects(item),
            "size_bytes": size_bytes,
            "bytes": encoded if all(value is not None for value in encoded) else None,
            "function": item.func_name,
            "successors": sorted(edge_map.get(address, []), key=lambda edge: (edge["to"], edge["kind"])),
            "branch_proof": branch_proofs.get(address),
            "target": syntactic_target(item),
        })
    report.reachable_function_entries = {
        int(fn_addr, 16)
        for fn_addr in ctx.func_insns
        if int(fn_addr, 16) in report.reachable_addresses
    }
    report.function_names = {
        int(fn_addr, 16): ctx.func_name_by_addr.get(fn_addr, fn_addr)
        for fn_addr in ctx.func_insns
        if int(fn_addr, 16) in report.reachable_function_entries
    }
    report.resolved_branches = {
        address: proof for address, proof in branch_proofs.items()
        if address in report.reachable_addresses
    }

    mnemonic_counts: Counter[str] = Counter()
    peripheral_counts: Counter[str] = Counter()
    sram_counts: Counter[int] = Counter()
    sram_access_map: Dict[int, Counter[str]] = {}
    memory_effects_by_address: Dict[int, List[Dict[str, Any]]] = {}

    def record_memory_effect(insn_address: int, space: str, access: str, *, address_value: int | None = None,
                             address_range: tuple[int, int] | None = None, source: str, resolved: bool = True,
                             detail: str | None = None) -> None:
        effect: Dict[str, Any] = {"space": space, "access": access, "source": source, "resolved": resolved}
        if address_value is not None:
            effect["address"] = f"0x{address_value:04X}"
        if address_range is not None:
            effect["address_range"] = [f"0x{address_range[0]:04X}", f"0x{address_range[1]:04X}"]
        if detail is not None:
            effect["detail"] = detail
        memory_effects_by_address.setdefault(insn_address, []).append(effect)

    def record_sram_access(address: int, access: str) -> None:
        sram_counts[address] += 1
        sram_access_map.setdefault(address, Counter())[access] += 1

    indirect_memory_accesses = 0
    unresolved_indirect_memory_accesses = 0
    unresolved_indirect_details: Dict[int, str] = {}
    inferred_pointer_ranges: Dict[int, str] = {}
    resolved_indirect_counts: Counter[str] = Counter()
    for address in report.reachable_addresses:
        item = by_address[address]
        mnemonic = item.mnemonic.lower()
        mnemonic_counts[mnemonic] += 1
        ops = item.operands
        if mnemonic in {"in", "out", "sbi", "cbi", "sbis", "sbic"} and ops:
            io_addr = parse_imm(ops[0])
            if io_addr is not None:
                info = ctx.hw_defs.lookup_io(io_addr)
                if info is not None:
                    if mnemonic in {"in", "sbis", "sbic"}:
                        access = "read"
                    elif mnemonic in {"sbi", "cbi"}:
                        access = "read-modify-write"
                    else:
                        access = "write"
                    peripheral_counts[f"{info.name}:{access}"] += 1
                    record_memory_effect(address, "peripheral", access, address_value=io_addr,
                                         source="direct-io", detail=info.name)
                else:
                    peripheral_counts[f"IO[0x{io_addr:02X}]:{mnemonic}"] += 1
                    access = "read" if mnemonic in {"in", "sbis", "sbic"} else "read-modify-write" if mnemonic in {"sbi", "cbi"} else "write"
                    record_memory_effect(address, "io", access, address_value=io_addr, source="direct-io")
        elif mnemonic in {"lds", "sts"} and len(ops) == 2:
            data_addr = parse_imm(ops[1] if mnemonic == "lds" else ops[0])
            if data_addr is not None:
                info = ctx.hw_defs.lookup_mem(data_addr)
                if info is not None:
                    access = "read" if mnemonic == "lds" else "write"
                    peripheral_counts[f"{info.name}:{access}"] += 1
                    record_memory_effect(address, "peripheral", access, address_value=data_addr,
                                         source="direct-data-memory", detail=info.name)
                elif ctx.hw_defs.is_sram(data_addr):
                    access = "read" if mnemonic == "lds" else "write"
                    record_sram_access(data_addr, access)
                    record_memory_effect(address, "sram", access, address_value=data_addr, source="direct")
                else:
                    record_memory_effect(address, "data-memory", "read" if mnemonic == "lds" else "write",
                                         address_value=data_addr, source="direct", resolved=False,
                                         detail="outside known peripheral/SRAM map")
        elif mnemonic in {"ld", "st", "ldd", "std"} and len(ops) == 2:
            indirect_memory_accesses += 1
            pointer_operand = ops[1] if mnemonic in {"ld", "ldd"} else ops[0]
            location = fn_by_address.get(address)
            effective_address = None
            if location is not None:
                _fn_addr, fn_insns, df = location
                index = next((i for i, candidate in enumerate(fn_insns) if candidate.addr == address), None)
                if index is not None and index < len(df.regs_before):
                    regs = df.regs_before[index]
                    pointer = parse_ptr_operand(pointer_operand)
                    if pointer is not None:
                        low, mode = pointer
                        base = get_pair_const(regs, low)
                        if base is not None:
                            effective_address = (base - 1) & 0xFFFF if mode == "-" else base
                    else:
                        displaced = parse_disp_operand(pointer_operand)
                        if displaced is not None:
                            low, displacement = displaced
                            base = get_pair_const(regs, low)
                            if base is not None:
                                effective_address = (base + displacement) & 0xFFFF
            if effective_address is None:
                loop_range = _infer_x_postincrement_loop_range(item, fn_by_address[address][1], labels) if mnemonic == "st" else None
                if loop_range is not None:
                    start, stop = loop_range
                    if all(ctx.hw_defs.is_sram(addr) for addr in range(start, stop)):
                        inferred_pointer_ranges[address] = f"SRAM[0x{start:04X}..0x{stop - 1:04X}]:write ({stop - start} bytes)"
                        for sram_address in range(start, stop):
                            record_sram_access(sram_address, "write")
                        record_memory_effect(address, "sram", "write", address_range=(start, stop - 1),
                                             source="inferred-x-postincrement-loop", detail=f"{stop - start} byte stores")
                        continue
                unresolved_indirect_memory_accesses += 1
                pointer = parse_ptr_operand(pointer_operand)
                displaced = parse_disp_operand(pointer_operand)
                pair_low = pointer[0] if pointer is not None else displaced[0] if displaced is not None else None
                pair_name = {26: "X", 28: "Y", 30: "Z"}.get(pair_low, "unknown")
                unresolved_indirect_details[address] = (
                    f"{mnemonic} {', '.join(ops)}: {pair_name} base is not a known constant here"
                )
                record_memory_effect(address, "unknown", "read" if mnemonic in {"ld", "ldd"} else "write",
                                     source="indirect-pointer", resolved=False,
                                     detail=unresolved_indirect_details[address])
            else:
                access = "read" if mnemonic in {"ld", "ldd"} else "write"
                info = ctx.hw_defs.lookup_mem(effective_address)
                if info is not None:
                    resolved_indirect_counts[f"{info.name}:{access}"] += 1
                    record_memory_effect(address, "peripheral", access, address_value=effective_address,
                                         source="resolved-pointer", detail=info.name)
                elif ctx.hw_defs.is_sram(effective_address):
                    record_sram_access(effective_address, access)
                    resolved_indirect_counts[f"SRAM[0x{effective_address:04X}]:{access}"] += 1
                    record_memory_effect(address, "sram", access, address_value=effective_address,
                                         source="resolved-pointer")
                else:
                    unresolved_indirect_memory_accesses += 1
                    unresolved_indirect_details[address] = (
                        f"{mnemonic} {', '.join(ops)}: computed address 0x{effective_address:04X} "
                        "is outside the known peripheral/SRAM map"
                    )
                    record_memory_effect(address, "unknown", access, address_value=effective_address,
                                         source="indirect-pointer", resolved=False,
                                         detail=unresolved_indirect_details[address])
        elif mnemonic in {"lpm", "elpm"}:
            flash_address = None
            location = fn_by_address.get(address)
            if mnemonic == "lpm" and location is not None:
                _fn_addr, fn_insns, df = location
                index = next((i for i, candidate in enumerate(fn_insns) if candidate.addr == address), None)
                if index is not None and index < len(df.regs_before):
                    flash_address = get_pair_const(df.regs_before[index], 30)
            record_memory_effect(
                address,
                "flash",
                "read",
                address_value=flash_address,
                source="Z pointer" if mnemonic == "lpm" else "RAMPZ:Z pointer",
                resolved=flash_address is not None,
                detail=None if flash_address is not None else "program-memory address is not fully known",
            )

    for record in report.instruction_records:
        record["memory_effects"] = memory_effects_by_address.get(int(record["address"], 16), [])
    report.basic_blocks = _derive_basic_blocks(
        report.instruction_records,
        report.control_flow_edges,
        report.entry_addresses,
        report.reachable_function_entries,
    )
    report.natural_loops = _find_natural_loops(
        report.basic_blocks,
        report.control_flow_edges,
        report.entry_addresses,
        report.reachable_function_entries,
    )
    report.mnemonic_counts = dict(sorted(mnemonic_counts.items()))
    requirements: Dict[str, Dict[str, int]] = {}
    for mnemonic, count in sorted(mnemonic_counts.items()):
        families = [name for name, members in _TRANSLATION_REQUIREMENT_FAMILIES.items() if mnemonic in members]
        if is_cond_branch(mnemonic) and "control_flow" not in families:
            families.append("control_flow")
        if not families:
            families = ["review"]
        for family in families:
            requirements.setdefault(family, {})[mnemonic] = count
    report.translation_requirement_counts = requirements
    report.peripheral_access_counts = dict(sorted(peripheral_counts.items()))
    report.sram_access_counts = dict(sorted(sram_counts.items()))
    report.sram_access_map = {
        address: dict(sorted(accesses.items()))
        for address, accesses in sorted(sram_access_map.items())
    }
    report.resolved_indirect_access_counts = dict(sorted(resolved_indirect_counts.items()))
    report.indirect_memory_accesses = indirect_memory_accesses
    report.unresolved_indirect_memory_accesses = unresolved_indirect_memory_accesses
    report.unresolved_indirect_access_details = dict(sorted(unresolved_indirect_details.items()))
    report.inferred_pointer_ranges = dict(sorted(inferred_pointer_ranges.items()))
    return report
