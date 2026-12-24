"""Build an isolated generic AVR virtual-SRAM write fast-path experiment.

The original tested candidate is never overwritten or silently substituted.
This script does not establish equivalence; the resulting HEX must undergo
independent automatic I/O and timing comparison before any product change.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.cpp_compiler import CppCompiler


# Only rearrange the common data case; leave special I/O, virtual RAMPZ/EIND,
# SREG/SP and stack branches byte-for-byte unchanged.
FIRST = "  if (a < 0x20) r[a] = v;"
DATA = "  else if ((uint16_t)(a - kRamStart) < kDataSize) g_data[a - kRamStart] = v;"
FAST = ("  // Common SRAM writes first; the lower bound prevents unsigned I/O aliasing.\n"
        "  if (a >= kRamStart && (uint16_t)(a - kRamStart) < kDataSize) "
        "g_data[a - kRamStart] = v;\n"
        "  else if (a < 0x20) r[a] = v;")


def reordered_source(source: str) -> str:
    import re
    # Bounded exact function body: no global replacement of unrelated code.
    matches = list(re.finditer(
        r"FW_NOINLINE void mem_write\(uint16_t a, uint8_t v, uint(?:16|32)_t at\) \{.*?\n\}",
        source, flags=re.DOTALL))
    if len(matches) != 1:
        raise ValueError("Expected exactly one generated AVR mem_write function")
    body = matches[0].group()
    if body.count(FIRST) != 1 or body.count(DATA) != 1 or body.index(FIRST) > body.index(DATA):
        raise ValueError("Virtual memory write layout changed; no experiment built")
    changed = body.replace(FIRST, FAST, 1).replace(DATA + "\n", "", 1)
    return source[:matches[0].start()] + changed + source[matches[0].end():]


def restore_legacy_source(source: str) -> str:
    """Reproduce the pinned *old* HEX for a control, never for product output."""
    import re
    matches = list(re.finditer(
        r"FW_NOINLINE void mem_write\(uint16_t a, uint8_t v, uint(?:16|32)_t at\) \{.*?\n\}",
        source, flags=re.DOTALL))
    if len(matches) != 1:
        raise ValueError("Expected one current generated AVR mem_write function")
    body = matches[0].group()
    io = "  else if (a < kRamStart) _SFR_MEM8(a) = v;"
    if body.count(FAST) != 1 or body.count(io) != 1 or DATA in body:
        raise ValueError("Current virtual write layout changed; pinned control cannot be rebuilt")
    changed = body.replace(FAST, FIRST, 1).replace(io, io + "\n" + DATA, 1)
    return source[:matches[0].start()] + changed + source[matches[0].end():]


def build(source: Path, baseline_hex: Path, expected_hex: Path, output: Path,
          *, transform=reordered_source, change="Reorder virtual mem_write SRAM data-case before I/O",
          mcu: str = "atmega2560", retain_source: bool = False) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    report = {"status": "not_verified", "scope": "Experimental generated-code fast path, not firmware equivalence"}
    try:
        original = hashlib.sha256(baseline_hex.read_bytes()).hexdigest()
        if original != hashlib.sha256(expected_hex.read_bytes()).hexdigest():
            raise ValueError("Reconstruction baseline does not match frozen candidate HEX")
        changed = transform(source.read_text(encoding="utf-8"))
        result = CppCompiler().compile_cpp(changed, output / "fastpath.hex",
                                           mcu_type=mcu, f_cpu=16_000_000)
        if not result.get("success"):
            raise ValueError(f"Experimental candidate compile failed: {str(result.get('error'))[:500]}")
        variant = output / "fastpath.hex"
        digest = hashlib.sha256(variant.read_bytes()).hexdigest()
        if digest == original:
            raise ValueError("Experiment compiled to identical HEX; no independent performance probe")
        if retain_source:
            # Keep the *exact source compiled above*, not a second transform.
            # A separate -g build must still prove byte-identical program Flash
            # before any AVR PC is mapped to its lines.
            generated = output / "generated.cpp"
            generated.write_text(changed, encoding="utf-8")
            source_digest = hashlib.sha256(generated.read_bytes()).hexdigest()
            identity = output / "source_identity.json"
            identity.write_text(json.dumps({"candidate_sha256": digest,
                                            "generated_sha256": source_digest,
                                            "mcu": mcu}, indent=2) + "\n")
            report.update(generated_cpp=str(generated), source_identity=str(identity),
                          generated_sha256=source_digest)
        report.update(status="built_unverified", baseline_sha256=original,
                      variant_sha256=digest, variant_hex=str(variant),
                      change=change)
    except (OSError, UnicodeError, ValueError, RuntimeError) as exc:
        report["reason"] = f"{type(exc).__name__}: {exc}"[:600]
    (output / "experiment.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "baseline_hex", "expected_hex", "output"):
        parser.add_argument("--" + name.replace("_", "-"), type=Path, required=True)
    parser.add_argument("--mcu", default="atmega2560")
    args = parser.parse_args()
    report = build(args.source, args.baseline_hex, args.expected_hex, args.output, mcu=args.mcu)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["status"] == "built_unverified" else 2


if __name__ == "__main__":
    sys.exit(main())
