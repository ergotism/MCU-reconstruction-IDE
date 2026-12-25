"""Optional, fail-closed mapping of observed AVR PCs to generated C++ / IR lines.

A separate debug build is NEVER the firmware under test. Its program Flash
must match the exact tested candidate before any PC attribution is displayed.
No source line or nearest symbol is a call stack or a timing measurement.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.hex_utils import load_intel_hex


class AttributionUnavailable(Exception):
    pass


def identical_flash(left: Path, right: Path) -> bool:
    """Compare populated address/value pairs, not HEX record encoding or text."""
    a, seg_a = load_intel_hex(left, max_span_bytes=4 * 1024 * 1024)
    b, seg_b = load_intel_hex(right, max_span_bytes=4 * 1024 * 1024)
    return seg_a == seg_b and all(a[addr] == b[addr]
                                  for start, end in seg_a for addr in range(start, end))


def attribute_lines(ranked: list[dict], locations: list[str], generated: str,
                    *, source_filename: str = 'generated.cpp') -> dict:
    """Attribute only exact instruction line comments; never inherit nearby IR."""
    if len(locations) != len(ranked):
        raise AttributionUnavailable("addr2line count does not match observed PCs")
    lines = generated.splitlines()
    ir = Counter()
    cpp = Counter()
    unknown = 0
    for item, location in zip(ranked, locations):
        match = re.fullmatch(r"(.+):(\d+)(?: \(discriminator \d+\))?", location)
        if not match or Path(match.group(1)).name != source_filename:
            unknown += item["steps"]
            continue
        line = int(match.group(2))
        if line < 1 or line > len(lines):
            unknown += item["steps"]
            continue
        cpp[line] += item["steps"]
        # Only the emission line itself can attest to an original IR address.
        source = re.search(r"//\s+([0-9A-F]{4,6}):\s", lines[line - 1])
        if source:
            ir[source.group(1)] += item["steps"]
    # DWARF lines inside the diagnostic guarded pair: an *association*, not
    # proof that a conditional branch was taken. Zero mapped hits cannot rule
    # out compiler coalescing, inlining or missing ranked-PC coverage.
    block = {}
    in_block = False
    for index, line in enumerate(lines, 1):
        if 'guarded IR copy block' in line:
            in_block = True
            block['guard'] = block.get('guard', 0) + cpp[index]
        elif in_block and line == '  }':
            in_block = False
        elif in_block:
            kind = ('direct_flash' if re.search(r'r\[\d+\] = pgm_read_byte', line) and 'block_z' in line else
                    'direct_store' if 'g_data[block_x - kRamStart] = ' in line else
                    'fallback_flash' if ' = fw_lpm(p, ' in line and '// ' in line else
                    'fallback_store' if 'mem_write(p, r[' in line and '// ' in line else None)
            if kind is not None:
                block[kind] = block.get(kind, 0) + cpp[index]
    return {"ranked_pc_steps": sum(x["steps"] for x in ranked),
            "mapped_cpp_steps": sum(cpp.values()), "unmapped_steps": unknown,
            "guarded_block_line_hits": block,
            "exact_ir_comment_steps": sum(ir.values()),
            "top_ir_addresses": ir.most_common(20),
            "top_cpp_lines": [(line, steps, lines[line - 1].strip()[:180])
                              for line, steps in cpp.most_common(20)],
            "scope": "Exact AVR PC, byte-identical debug Flash, DWARF line; IR only if that exact C++ line has an IR comment. No call stack or timing proof."}


def ir_source_context(generated: str, addresses: list[str], radius: int = 2) -> list[dict]:
    """Show exact emitted instruction comments with bounded neighboring lines."""
    lines = generated.splitlines()
    result = []
    for address in addresses[:8]:
        pattern = re.compile(r"//\s+" + re.escape(address) + r":\s")
        matches = [i for i, line in enumerate(lines) if pattern.search(line)]
        result.append({"ir_address": address, "occurrences": len(matches),
                       "contexts": [{"line": i + 1,
                                     "lines": [line.strip()[:180] for line in
                                               lines[max(0, i - radius):min(len(lines), i + radius + 1)]]}
                                    for i in matches[:2]]})
    return result


def diagnose(candidate: Path, generated: Path, symbols: Path, comparison: Path,
             output: Path, *, compiler: str = "avr-g++", objcopy: str = "avr-objcopy",
             addr2line: str = "avr-addr2line") -> dict:
    output.mkdir(parents=True, exist_ok=True)
    result: dict = {"status": "unavailable", "candidate_sha256": hashlib.sha256(candidate.read_bytes()).hexdigest()}
    try:
        identity = json.loads(symbols.read_text())
        report = json.loads(comparison.read_text())
        if identity["candidate_sha256"] != result["candidate_sha256"] or not generated.is_file():
            raise AttributionUnavailable("Candidate HEX / identity manifest / source unavailable")
        source = generated.read_text()
        source_digest = hashlib.sha256(generated.read_bytes()).hexdigest()
        if (identity.get("generated_sha256") is not None and
                identity["generated_sha256"] != source_digest):
            raise AttributionUnavailable("Saved generated source differs from attested experiment")
        ranked = report["uart_rx_enable_reconstructed"]["pre_rxen_ranked_pcs"]
        steps = report["uart_rx_enable_reconstructed"]["steps_before_first_usart0_enable"]
        if not ranked or steps is None or sum(x["steps"] for x in ranked) > steps:
            raise AttributionUnavailable("No valid selected MCU pre-RXEN0 PC profile")
        elf, hex_path = output / "debug.elf", output / "debug.hex"
        flags = ["-mmcu=atmega2560", "-DF_CPU=16000000UL", "-Os", "-Wall", "-std=c++14", "-g"]
        subprocess.run([compiler, *flags, "-o", str(elf), str(generated)],
                       capture_output=True, text=True, check=True, timeout=180)
        subprocess.run([objcopy, "-O", "ihex", "-R", ".eeprom", str(elf), str(hex_path)],
                       capture_output=True, text=True, check=True, timeout=30)
        if not identical_flash(candidate, hex_path):
            raise AttributionUnavailable("Separate -g debug build has different Flash; PC mapping forbidden")
        # avr-addr2line -f produces two lines per address (function, location).
        addresses = [f"0x{x['pc_word'] * 2:x}" for x in ranked]
        response = subprocess.run([addr2line, "-f", "-C", "-e", str(elf), *addresses],
                                  capture_output=True, text=True, check=True, timeout=120)
        lines = response.stdout.splitlines()
        if len(lines) != 2 * len(ranked):
            raise AttributionUnavailable("Unexpected AVR addr2line response")
        result.update(attribute_lines(ranked, lines[1::2], source))
        result["top_ir_context"] = ir_source_context(source, [address for address, _ in
                                                              result["top_ir_addresses"][:6]])
        result.update(status="attributed", observed_steps=steps,
                      debug_flash_identical=True, debug_elf_sha256=hashlib.sha256(elf.read_bytes()).hexdigest())
    except (AttributionUnavailable, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        result["reason"] = f"{type(exc).__name__}: {exc}"[:500]
    (output / "attribution.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("candidate", "generated", "symbols", "comparison", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    result = diagnose(args.candidate, args.generated, args.symbols, args.comparison, args.output)
    print(f"::notice title=Pre-RXEN0 IR attribution::{json.dumps(result, ensure_ascii=False)[:2300]}")


if __name__ == "__main__":
    main()
