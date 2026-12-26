"""Bounded, firmware-agnostic diagnostic of the AVR -> IR -> C++ path.

No behavioral PASS is possible here. On unsupported instructions the report is
BLOCKED and no candidate HEX is written. On success the output HEX is still
unverified until a separate I/O scenario compares two *different* images.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

# Also work when invoked as `python tools/profile_avr_reconstruction.py`
# from a clean checkout, without a caller-supplied PYTHONPATH.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.analysis.ir_cpp_emitter import emit_cpp
from core.analysis.ir_program import build_ir_program
from core.backends.avr_backend import AVRBackend
from core.cpp_compiler import CppCompiler
from core.toolchain_finder import find_tool
from tools.audit_avr_register_sharing import audit_register_sharing
from tools.audit_avr_flag_liveness import audit_flag_liveness


def parse_avr_text_symbols(text: str) -> list[dict]:
    """avr-nm text symbols use byte addresses; AVR PC snapshots use word addresses."""
    result = []
    for line in text.splitlines():
        match = re.match(r"^([0-9a-fA-F]{4,8})\s+([tTwW])\s+(.+)$", line)
        if match:
            result.append({"address_byte": int(match.group(1), 16),
                           "name": match.group(3)[:240]})
    return result[:10000]


def avr_disassembly_at_pcs(listing: str, pc_words: list[int]) -> dict[int, str]:
    """Match *exact* AVR word PCs to objdump byte addresses, never nearest lines.

    Returns only requested instruction text; it does not infer C++ source lines
    or a call stack. Caller must independently attest ELF/HEX identity.
    """
    requested = {pc * 2: pc for pc in pc_words if type(pc) is int and pc >= 0}
    found: dict[int, str] = {}
    for line in listing.splitlines():
        match = re.match(r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+)+(\S.*)$", line)
        if match:
            address = int(match.group(1), 16)
            if address in requested:
                found[requested[address]] = match.group(2).strip()[:180]
    return found


def resolve_pc_symbol(pc_word: int, symbols: list[dict]) -> dict | None:
    """Nearest preceding text symbol; only use with an exact candidate HEX match."""
    address = pc_word * 2
    entries = (item for item in symbols if item["address_byte"] <= address)
    preceding = max(entries, key=lambda item: item["address_byte"], default=None)
    if preceding is None:
        return None
    return {"name": preceding["name"], "symbol_address_byte": preceding["address_byte"],
            "pc_address_byte": address, "offset_byte": address - preceding["address_byte"],
            "scope": "nearest preceding symbol; not a call stack or exact source line"}


def possible_call_cycles(program) -> list[list[str]]:
    """Conservative SCCs including *all* unresolved indirect-call targets.

    This is a possibility report, not proof that a cycle executes at runtime.
    """
    nodes = program.functions
    graph = {a: program.callees_of(a) & nodes.keys() for a in nodes}
    index = 0
    indices, low, stack, on_stack, cycles = {}, {}, [], set(), []

    def visit(node):
        nonlocal index
        indices[node] = low[node] = index
        index += 1
        stack.append(node)
        on_stack.add(node)
        for target in graph[node]:
            if target not in indices:
                visit(target)
                low[node] = min(low[node], low[target])
            elif target in on_stack:
                low[node] = min(low[node], indices[target])
        if low[node] == indices[node]:
            component = []
            while True:
                value = stack.pop()
                on_stack.remove(value)
                component.append(value)
                if value == node:
                    break
            if len(component) > 1 or node in graph[node]:
                cycles.append([f"0x{a:04X} {nodes[a].name}" for a in sorted(component)])

    for node in nodes:
        if node not in indices:
            visit(node)
    return sorted(cycles, key=lambda component: component[0])[:20]


def profile(firmware: Path, mcu: str, f_cpu: int, output: Path, *,
            legacy_memory_order: bool = False) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    report = {"input_sha256": hashlib.sha256(firmware.read_bytes()).hexdigest(),
              "mcu": mcu, "f_cpu": f_cpu, "status": "started", "stages_s": {},
              "scope": "static reconstruction diagnostic; no I/O equivalence test"}
    started = time.monotonic()
    try:
        disassembly = AVRBackend().disassemble(firmware, mcu_type=mcu)
        report["stages_s"]["disassemble"] = round(time.monotonic() - started, 3)
        asm = disassembly["asm_text"]
        report["asm_characters"] = len(asm)
        started = time.monotonic()
        program = build_ir_program(asm, mcu_type=mcu, f_cpu=f_cpu)
        report["stages_s"]["ir"] = round(time.monotonic() - started, 3)
        report["reachable_instructions"] = len(program.records)
        report["function_count"] = len(program.functions)
        report["possible_call_cycles"] = possible_call_cycles(program)
        report["register_sharing"] = audit_register_sharing(program)
        report["flag_liveness"] = audit_flag_liveness(program)
        report["ir_problems"] = program.problems[:20]
        report["ir_problem_count"] = len(program.problems)
        report["unresolved_transfers"] = len(program.report.unresolved_transfers)
        report["truncated"] = program.report.truncated
        started = time.monotonic()
        result = emit_cpp(program)
        report["stages_s"]["emit_cpp"] = round(time.monotonic() - started, 3)
        report["emitter_problems"] = result.problems[:20]
        report["emitter_problem_count"] = len(result.problems)
        report["unsupported_count"] = len(result.unsupported)
        report["unsupported_reasons"] = dict(Counter(result.unsupported.values()).most_common(20))
        report["unsupported_examples"] = [
            {"address": f"0x{addr:04X}", "reason": why,
             "nearby": [
                 {"address": f"0x{at:04X}", "mnemonic": record["mnemonic"],
                  "operands": record.get("operands", "")}
                 for at, record in program.records.items() if addr - 24 <= at <= addr + 4
             ][:16]}
            for addr, why in list(result.unsupported.items())[:20]]
        if not result.ok:
            report["status"] = "blocked"
        else:
            if legacy_memory_order:
                # Only reproduce an earlier control HEX in diagnostics; product
                # emit_cpp() always uses its current runtime. Fail closed when
                # that exact reversible change is not present.
                from tools.probe_avr_memory_fastpath import restore_legacy_source
                result.code = restore_legacy_source(result.code)
            report["diagnostic_runtime_order"] = "legacy_control" if legacy_memory_order else "current"
            report["cpp_characters"] = len(result.code)
            # Compare the original program's emulated SRAM region against the
            # actual static RAM of the compiled candidate. Neither includes
            # a measured maximum run-time C++ call stack/heap.
            report["virtual_sram"] = {
                name: int(match.group(1), 16)
                for name in ("kDataSize", "kStackSize")
                if (match := re.search(rf"constexpr uint16_t {name} = 0x([0-9A-Fa-f]+);", result.code))
            }
            # The source is useful for reviewing compiler failures; it is not
            # the user's source code and must not be mislabelled as such.
            (output / "generated.cpp").write_text(result.code, encoding="utf-8")
            started = time.monotonic()
            built = CppCompiler().compile_cpp(result.code, output / "candidate.hex",
                                              mcu_type=mcu, f_cpu=f_cpu,
                                              diagnostic_elf=output / "candidate.elf")
            report["stages_s"]["compile"] = round(time.monotonic() - started, 3)
            report["ram_static_used"] = built.get("ram_static_used")
            report["ram_static_end_exclusive"] = built.get("ram_static_end_exclusive")
            report["ram_size"] = built.get("ram_size")
            report["ram_free_before_stack_heap"] = built.get("ram_free_before_stack_heap")
            if built.get("success"):
                report["status"] = "candidate_unverified"
                report["candidate_sha256"] = hashlib.sha256((output / "candidate.hex").read_bytes()).hexdigest()
                elf = output / "candidate.elf"
                nm = find_tool("avr-nm")
                if nm and elf.is_file():
                    try:
                        symbols = subprocess.run([str(nm), "-nC", "--defined-only", str(elf)],
                                                 capture_output=True, text=True, timeout=30, check=True)
                        entries = parse_avr_text_symbols(symbols.stdout)
                        (output / "candidate_symbols.json").write_text(json.dumps({
                            "candidate_sha256": report["candidate_sha256"],
                            "elf_sha256": hashlib.sha256(elf.read_bytes()).hexdigest(),
                            "address_units": "byte", "symbols": entries},
                            ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                        report["candidate_symbol_count"] = len(entries)
                    except (OSError, subprocess.SubprocessError) as exc:
                        report["symbol_error"] = f"{type(exc).__name__}: {exc}"[:300]
                else:
                    report["symbol_error"] = "avr-nm or linked ELF unavailable"
            else:
                report["status"] = "compile_failed"
                report["compiler_error"] = str(built.get("error", ""))[:4000]
                (output / "candidate.hex").unlink(missing_ok=True)
    except Exception as exc:
        report["status"] = "analysis_error"
        report["error"] = f"{type(exc).__name__}: {exc}"[:4000]
    (output / "diagnostic.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                                               encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firmware", type=Path, required=True)
    parser.add_argument("--mcu", required=True)
    parser.add_argument("--f-cpu", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--legacy-memory-order", action="store_true",
                        help="Rebuild a historical control candidate only; not product code")
    args = parser.parse_args()
    result = profile(args.firmware, args.mcu, args.f_cpu, args.output,
                     legacy_memory_order=args.legacy_memory_order)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 1 if result["status"] == "analysis_error" else 0


if __name__ == "__main__":
    sys.exit(main())
