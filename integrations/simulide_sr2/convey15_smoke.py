"""Repeatability of a compiled convey15 reference on a minimal Mega UART test jig.

This is NOT a comparison with a reconstructed firmware or physical RAMPS board.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.emulator.simulide_automation import SimulIDEAutomation
from integrations.simulide_sr2.uart_smoke import MCU, TERM, fixture


def run(source_tree: Path, executable: Path, firmware: Path, output: Path) -> dict:
    circuit = fixture(source_tree, output)
    scenario = {"duration_s": .09, "tolerance_s": .00002, "inputs": [],
                "channels": {f"{MCU}-PORTE1": f"{MCU}-PORTE1"},
                "serial": {"terminal_id": TERM, "baudrate": 115200, "capture_from_s": .012,
                           "inputs": [{"time_s": .025, "text": "I6\n"},
                                      {"time_s": .05, "text": "G5 S1000\n"}],
                           "required_outputs": ["convey15 v2.4.0", "G5: speed=1000"]}}
    result = SimulIDEAutomation(executable, timeout_s=120).verify(
        circuit, MCU, "atmega2560", firmware, firmware, scenario, output / "identical")
    report = result["report"]
    if not report["matched_observations"] or not report.get("serial_matched"):
        raise AssertionError("two runs of the same convey15 reference did not match")
    received = bytes.fromhex(report["serial_original_hex"])
    if received.count(b"convey15 v2.4.0") != 1 or received.count(b"G5: speed=1000") != 1:
        raise AssertionError("expected responses were missing or duplicated")
    return {"report_path": result["report_path"], "serial_rx": received.decode("ascii", errors="replace"),
            "scope": "reference HEX versus itself; only two commands on a minimal UART test jig"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-tree", type=Path, required=True)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--firmware", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(run(args.source_tree, args.runner, args.firmware, args.output), ensure_ascii=False, indent=2))
