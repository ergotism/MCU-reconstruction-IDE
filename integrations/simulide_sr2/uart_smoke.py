"""Real managed Mega2560 UART0 smoke using a CI-compiled *test-only* HEX."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.emulator.simulide_automation import SimulIDEAutomation
from core.emulator.simulide_inspector import inspect_circuit

MCU = "mega2560-63"
TERM = "SerialTerm-901"


def fixture(source_tree: Path, output: Path) -> Path:
    original = source_tree / "resources/data/arduino/Mega/Mega.sim1"
    text = original.read_text(encoding="utf-8")
    old = [
        ('<item itemtype="Connector" uid="connector-632" startpinid="Tunnel-53-pin" '
         'endpinid="mega2560-63-PORTE1" pointList="-356,-388,-348,-388" />'),
        ('<item itemtype="Connector" uid="connector-633" startpinid="Tunnel-54-pin" '
         'endpinid="mega2560-63-PORTE0" pointList="-356,-396,-348,-396" />'),
    ]
    if any(text.count(wire) != 1 for wire in old) or text.count("</circuit>") != 1:
        raise ValueError("Pinned Mega.sim1 UART pins changed; refuse to guess wiring")
    for wire in old:
        text = text.replace(wire, "")
    terminal = (f'<item itemtype="SerialTerm" CircId="{TERM}" mainComp="false" '
                'Show_id="false" Show_Val="false" Pos="-408,-400" rotation="0" '
                'hflip="-1" vflip="1" label="UART0 test" idLabPos="-20,-32" '
                'valLabPos="-16,20" valLabRot="0" Baudrate="115200 _Bauds" '
                'DataBits="8 _Bits" StopBits="1 _Bits" SerialMon="false" />')
    tx = (f'<item itemtype="Connector" uid="connector-901" startpinid="{TERM}-pin0" '
          f'endpinid="{MCU}-PORTE0" pointList="-384,-408,-356,-396" />')
    rx = (f'<item itemtype="Connector" uid="connector-902" startpinid="{TERM}-pin1" '
          f'endpinid="{MCU}-PORTE1" pointList="-384,-392,-356,-388" />')
    output.mkdir(parents=True, exist_ok=True)
    result = output / "circuit.sim1"
    result.write_text(text.replace("</circuit>", terminal + "\n" + tx + "\n" + rx + "\n</circuit>"),
                      encoding="utf-8")
    info = inspect_circuit(result)
    for terminal_pin, mcu_pin in (("pin0", "PORTE0"), ("pin1", "PORTE1")):
        assert any({f"{TERM}-{terminal_pin}", f"{MCU}-{mcu_pin}"} <= set(net["pins"])
                   for net in info["nets"])
    return result


def run(source_tree: Path, executable: Path, normal: Path, inverse: Path, output: Path) -> dict:
    circuit = fixture(source_tree, output)
    scenario = {"duration_s": .05, "tolerance_s": .00002, "inputs": [],
                "channels": {f"{MCU}-PORTE1": f"{MCU}-PORTE1"},
                "serial": {"terminal_id": TERM, "baudrate": 115200, "capture_from_s": 0,
                           "timing_tolerance_s": 0,
                           "inputs": [{"time_s": .003, "text": "G5 S1000\n"}],
                           "required_outputs": ["G5 S1000\n!"]}}
    runner = SimulIDEAutomation(executable, timeout_s=120)
    same = runner.verify(circuit, MCU, "atmega2560", normal, normal, scenario, output / "same")
    if (not same["report"]["matched_observations"] or not same["report"].get("serial_matched") or
            same["report"]["serial_timing"]["matched"] is not True or
            same["report"]["serial_timing"]["max_delta_ps"] != 0):
        raise AssertionError("identical UART firmware runs differed in bytes, VCD or exact TX time")
    if bytes.fromhex(same["report"]["serial_original_hex"]) != b"G5 S1000\n!":
        raise AssertionError("UART did not echo the full command + acknowledgement")
    scenario["serial"]["required_outputs"] = []
    different = runner.verify(circuit, MCU, "atmega2560", normal, inverse, scenario, output / "different")
    if different["report"]["matched_observations"] or different["report"].get("serial_matched"):
        raise AssertionError("UART mismatch was falsely reported as matching")
    return {"same_report": same["report_path"], "different_report": different["report_path"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-tree", type=Path, required=True)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--normal", type=Path, required=True)
    parser.add_argument("--inverse", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(run(args.source_tree, args.runner, args.normal, args.inverse, args.output),
                     ensure_ascii=False, indent=2))
