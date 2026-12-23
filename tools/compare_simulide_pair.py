"""Run a generic two-HEX SimulIDE scenario; never conflate test errors with mismatch.

A mismatch is a completed comparison, NOT a PASS. A transport/runner error is
NOT_VERIFIED. Neither outcome establishes universal firmware equivalence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.emulator.simulide_automation import SimulIDEAutomation
from core.emulator.simulide_controller import SimulIDEError


def compare(runner: Path, circuit: Path, circ_id: str, mcu: str, original: Path,
            candidate: Path, scenario: Path, output: Path, *, timeout_s: int = 120) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    manifest = {"status": "not_verified", "original_sha256": None,
                "candidate_sha256": None, "equivalence_proven": False}
    try:
        manifest["original_sha256"] = hashlib.sha256(original.read_bytes()).hexdigest()
        manifest["candidate_sha256"] = hashlib.sha256(candidate.read_bytes()).hexdigest()
        if manifest["original_sha256"] == manifest["candidate_sha256"]:
            raise SimulIDEError("Two independent HEX images required; input files have identical SHA-256.")
        plan = json.loads(scenario.read_text(encoding="utf-8"))
        result = SimulIDEAutomation(runner, timeout_s=timeout_s).verify(
            circuit, circ_id, mcu, original, candidate, plan, output)
        report = result["report"]
        manifest.update({"status": "observations_match" if report["matched_observations"] else "mismatch",
                         "mismatch_count": report["mismatch_count"],
                         "report_path": result["report_path"]})
    except (SimulIDEError, OSError, ValueError, KeyError) as exc:
        manifest["error"] = f"{type(exc).__name__}: {exc}"[:1000]
    (output / "comparison.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                                            encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("runner", "circuit", "original", "candidate", "scenario", "output"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--circ-id", required=True)
    parser.add_argument("--mcu", required=True)
    parser.add_argument("--timeout-s", type=int, default=120)
    args = parser.parse_args()
    result = compare(args.runner, args.circuit, args.circ_id, args.mcu,
                     args.original, args.candidate, args.scenario, args.output,
                     timeout_s=args.timeout_s)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 2 if result["status"] == "not_verified" else 0


if __name__ == "__main__":
    sys.exit(main())
