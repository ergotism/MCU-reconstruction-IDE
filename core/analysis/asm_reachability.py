"""Conservative instruction-level reachability for textual AVR assembly.

This is an analysis aid, not a proof of runtime reachability: conditional branches
are followed both ways, and direct calls include both callee and continuation.
Value propagation and interrupt-enable state are intentionally not inferred.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Dict, Iterable, Set

from core.analysis.analysis_db import AnalysisDB
from core.analysis.avr_hardware_defs import HardwareDefs
from core.analysis.dataflow import is_cond_branch, resolve_branch_target
from core.analysis.static_analyzer import AnalysisContext, ParsedInsn, _parse_asm_into_context

_CALL_MNEMS = frozenset({"call", "rcall"})
_UNCOND_MNEMS = frozenset({"jmp", "rjmp"})
_SKIP_MNEMS = frozenset({"sbic", "sbis", "sbrc", "sbrs", "cpse"})
_STOP_MNEMS = frozenset({"ret", "reti", "ijmp", "eijmp"})
_INDIRECT_CALL_MNEMS = frozenset({"icall", "eicall"})


@dataclass
class AsmReachabilityReport:
    """Conservative reachable instruction addresses and unresolved transfers."""

    entry_addresses: Set[int] = field(default_factory=set)
    reachable_addresses: Set[int] = field(default_factory=set)
    unresolved_transfers: Dict[int, str] = field(default_factory=dict)
    truncated: bool = False

    @property
    def reachable_address_hex(self) -> Set[str]:
        return {f"0x{address:04X}" for address in self.reachable_addresses}


def analyze_asm_reachability(
    raw_asm: str,
    entry_addresses: Iterable[int | str],
    *,
    mcu_type: str = "atmega328p",
    f_cpu: int = 16_000_000,
    max_instructions: int = 100_000,
) -> AsmReachabilityReport:
    """Walk a conservative instruction CFG from one or more byte-address roots.

    Direct calls are treated as two possible edges (callee and return-site), so
    this computes a safe over-approximation rather than call/return-sensitive
    execution. Indirect jumps are recorded and stop that path. Entry points are
    instruction addresses, not function names; pass the RESET handler address,
    not zero, when the vector table itself should not be traversed as code.
    """
    report = AsmReachabilityReport()
    db = AnalysisDB(mcu_type=mcu_type, architecture="avr")
    ctx = AnalysisContext(
        raw_asm=raw_asm or "",
        db=db,
        mcu_type=mcu_type,
        architecture="avr",
        f_cpu=int(f_cpu),
        hw_defs=HardwareDefs(mcu_type=mcu_type),
    )
    if raw_asm and raw_asm.strip():
        _parse_asm_into_context(ctx)

    by_address: Dict[int, ParsedInsn] = {}
    for insns in ctx.func_insns.values():
        for insn in insns:
            by_address.setdefault(int(insn.addr), insn)
    if not by_address:
        return report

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

    roots: Set[int] = set()
    for entry in entry_addresses:
        try:
            root = int(entry, 0) if isinstance(entry, str) else int(entry)
        except (TypeError, ValueError):
            continue
        if root in by_address:
            roots.add(root)
    report.entry_addresses = set(roots)
    pending = deque(roots)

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

        if mnemonic in _STOP_MNEMS:
            if mnemonic in {"ijmp", "eijmp"}:
                report.unresolved_transfers[address] = mnemonic
            continue
        if mnemonic in _UNCOND_MNEMS:
            target = resolve_branch_target(insn, labels)
            if target in by_address:
                pending.append(target)
            else:
                report.unresolved_transfers[address] = mnemonic
            continue
        if mnemonic in _CALL_MNEMS:
            target = resolve_branch_target(insn, labels)
            if target in by_address:
                pending.append(target)
            else:
                report.unresolved_transfers[address] = mnemonic
            if fallthrough is not None:
                pending.append(fallthrough)
            continue
        if mnemonic in _INDIRECT_CALL_MNEMS:
            report.unresolved_transfers[address] = mnemonic
            if fallthrough is not None:
                pending.append(fallthrough)
            continue
        if is_cond_branch(mnemonic):
            target = resolve_branch_target(insn, labels)
            if target in by_address:
                pending.append(target)
            else:
                report.unresolved_transfers[address] = mnemonic
            if fallthrough is not None:
                pending.append(fallthrough)
            continue
        if mnemonic in _SKIP_MNEMS:
            if fallthrough is not None:
                pending.append(fallthrough)
                skipped_instruction_end = next_address.get(fallthrough)
                if skipped_instruction_end is not None:
                    pending.append(skipped_instruction_end)
            continue
        if fallthrough is not None:
            pending.append(fallthrough)

    return report
