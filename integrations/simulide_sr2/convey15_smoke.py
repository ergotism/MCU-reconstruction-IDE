"""Repeatability of a compiled convey15 reference on a minimal Mega UART test jig.

This is NOT a comparison with a reconstructed firmware or physical RAMPS board.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.emulator.simulide_automation import SimulIDEAutomation, validate_pc_irq_partition
from integrations.simulide_sr2.uart_smoke import MCU, TERM, fixture


def run(source_tree: Path, executable: Path, firmware: Path, output: Path) -> dict:
    circuit = fixture(source_tree, output)
    scenario = {"duration_s": .09, "tolerance_s": .00002, "inputs": [],
                "channels": {f"{MCU}-PORTE1": f"{MCU}-PORTE1"},
                "pc_time_windows": [{"start_s": .03, "end_s": .045}],
                "pc_time_irq_partition": True,
                "serial": {"terminal_id": TERM, "baudrate": 115200, "capture_from_s": .012,
                           "timing_tolerance_s": 0,
                           "inputs": [{"time_s": .025, "text": "I6\n"},
                                      {"time_s": .05, "text": "G5 S1000\n"}],
                           "required_outputs": ["convey15 v2.4.0", "G5: speed=1000"]}}
    result = SimulIDEAutomation(executable, timeout_s=120).verify(
        circuit, MCU, "atmega2560", firmware, firmware, scenario, output / "identical")
    report = result["report"]
    if (not report["matched_observations"] or not report.get("serial_matched") or
            report["serial_timing"]["matched"] is not True or
            report["serial_timing"]["max_delta_ps"] != 0):
        raise AssertionError("two runs of the same convey15 reference differed in exact TX time")
    irq_partitions = []
    for side in report['runs']:
        response = side['response']
        row = validate_pc_irq_partition(response, scenario['pc_time_windows'],
                                        response['flash_size_words'])['windows'][0]
        part = row['irq_partition']
        if (not row['total_steps'] or not part['entries'] or not part['exits'] or
                not part['irq_interior'] or not part['foreground_steps']):
            raise AssertionError('Independent same-HEX reference did not exercise IRQ and foreground')
        irq_partitions.append({'total_steps': row['total_steps'],
                               'total_scheduled_cycles': row['total_scheduled_cycles'],
                               'foreground_steps': part['foreground_steps'],
                               'foreground_scheduled_cycles': part['foreground_scheduled_cycles'],
                               'transition_steps': part['transition_steps'],
                               'transition_scheduled_cycles': part['transition_scheduled_cycles'],
                               'entries': part['entries'], 'exits': part['exits'],
                               'irq_interior': sorted(part['irq_interior'], key=lambda item: item['name'])})
    if irq_partitions[0] != irq_partitions[1]:
        raise AssertionError('Independent same-HEX reference IRQ/foreground budgets differed')
    received = bytes.fromhex(report["serial_original_hex"])
    if received.count(b"convey15 v2.4.0") != 1 or received.count(b"G5: speed=1000") != 1:
        raise AssertionError("expected responses were missing or duplicated")
    # Independent second scenario exercises a broader parser/configuration
    # subset. This does not verify motion, homing or physical peripherals.
    commands = [
        ("G4 S400\n", "G4: accel=400"),
        ("G6 S3\r\n", "G6: divisions=3"),
        ("G7 S200\n", "G7: steps/div=200"),
        ("G8 S0\n", "G8: direction=0"),
        ("G9 S100\n", "G9: pause_ms=100"),
        ("G10 S90 P0\n", "G10: servo 0 -> 90"),
        ("G11 S1\n", "G11: stub, S=1"),
        ("G12 S1\n", "G12: autoPause=1"),
        ("G13 S500\n", "G13: servoDetachDelayMs=500"),
        ("G21 S1200 P0\n", "G21: axis 0 speed=1200"),
        ("G21 S1300 P1\n", "G21: axis 1 speed=1300"),
        ("G21 S1200 P2\n", "Err: axis 0-1"),
    ]
    sweep = {"duration_s": .19, "tolerance_s": .00002, "inputs": [],
             "channels": {f"{MCU}-PORTE1": f"{MCU}-PORTE1"},
             "serial": {"terminal_id": TERM, "baudrate": 115200, "capture_from_s": .01,
                        "timing_tolerance_s": 0,
                        "inputs": [{"time_s": round(.02 + .013 * i, 6), "text": command}
                                   for i, (command, _) in enumerate(commands)],
                        "required_outputs": [response for _, response in commands]}}
    broader = SimulIDEAutomation(executable, timeout_s=120).verify(
        circuit, MCU, "atmega2560", firmware, firmware, sweep, output / "config-commands")
    if (not broader["report"]["matched_observations"] or
            broader["report"]["serial_timing"]["matched"] is not True or
            broader["report"]["serial_timing"]["max_delta_ps"] != 0):
        raise AssertionError("configuration command sweep differed in exact TX time")
    return {"report_path": result["report_path"], "config_report_path": broader["report_path"],
            "same_hex_irq_partition": irq_partitions[0],
            "commands_exercised": ["I6", "G5"] + [text.strip() for text, _ in commands],
            "scope": "reference HEX versus itself; parser/config UART tests on a minimal Mega jig, "
                     "not motion/homing or reconstructed firmware equivalence"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-tree", type=Path, required=True)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--firmware", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(run(args.source_tree, args.runner, args.firmware, args.output), ensure_ascii=False, indent=2))
