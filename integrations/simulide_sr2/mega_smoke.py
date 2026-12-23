"""Real Mega 2560 GPIO smoke: not a convey15 test and not a UART test."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from integrations.simulide_sr2.smoke import program, write_hex
from core.emulator.simulide_automation import SimulIDEAutomation
from core.emulator.simulide_inspector import inspect_circuit

MCU = "mega2560-63"
SOURCE = "Voltage Source-901"


def fixture(source_tree: Path, output: Path) -> Path:
    original = source_tree / "resources/data/arduino/Mega/Mega.sim1"
    text = original.read_text(encoding="utf-8")
    old = ('<item itemtype="Connector" uid="connector-625" '
           'startpinid="Tunnel-68-pin" endpinid="mega2560-63-PORTD2" '
           'pointList="-172,-180,-172,-188" />')
    if text.count(old) != 1 or text.count("</circuit>") != 1:
        raise ValueError("Pinned Mega.sim1 changed; refuse to guess a digital pin")
    text = text.replace(old, "")
    voltage = (f'<item itemtype="Voltage Source" CircId="{SOURCE}" mainComp="false" '
               'ShowProp="MaxValue" Show_id="true" Show_Val="true" Pos="-240,-192" '
               'rotation="0" hflip="1" vflip="1" label="Controlled PD2" '
               'idLabPos="-32,-48" labelrot="0" valLabPos="0,30" valLabRot="0" '
               'Running="true" Value_Volt="0 V" MaxValue="5 V" />')
    wire = (f'<item itemtype="Connector" uid="connector-901" '
            f'startpinid="{SOURCE}-outPin" endpinid="{MCU}-PORTD2" '
            'pointList="-212,-176,-172,-188" />')
    result = output / "circuit.sim1"
    result.write_text(text.replace("</circuit>", voltage + "\n" + wire + "\n</circuit>"), encoding="utf-8")
    inventory = inspect_circuit(result)
    assert MCU in {m["CircId"] for m in inventory["mcus"]}
    assert {f"{SOURCE}-outPin", f"{MCU}-PORTD2"} <= {
        pin for net in inventory["nets"] for pin in net["pins"]}
    return result


def run(source_tree: Path, executable: Path, output: Path) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    circuit = fixture(source_tree, output)
    normal = output / "normal.hex"
    inverse = output / "inverse.hex"
    # PORTB/DDRB/PIND I/O addresses are the same on Mega2560 as on Mega328.
    # The 11-instruction loop does not use the stack or interrupts.
    write_hex(normal, program(False))
    write_hex(inverse, program(True))
    scenario = {"duration_s": .006, "tolerance_s": .00002,
                "inputs": [{"time_s": t, "pinid": f"{SOURCE}-outPin", "value": v}
                           for t, v in ((0, 0), (.002, 1), (.004, 0))],
                "channels": {f"{MCU}-PORTB0": f"{MCU}-PORTB0",
                             f"{MCU}-PORTB1": f"{MCU}-PORTB1"}}
    runner = SimulIDEAutomation(executable, timeout_s=120)
    same = runner.verify(circuit, MCU, "atmega2560", normal, normal, scenario, output / "same")
    if not same["report"]["matched_observations"]:
        raise AssertionError("same Mega firmware did not match")
    for channel in scenario["channels"]:
        if len(same["report"]["original"]["signals"][channel]["edges"]) < 2:
            raise AssertionError("Mega channel did not toggle: " + channel)
    different = runner.verify(circuit, MCU, "atmega2560", normal, inverse, scenario, output / "different")
    if different["report"]["matched_observations"]:
        raise AssertionError("different Mega firmware falsely matched")
    return {"same_report": same["report_path"], "different_report": different["report_path"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-tree", type=Path, required=True)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(run(args.source_tree, args.runner, args.output), ensure_ascii=False, indent=2))
