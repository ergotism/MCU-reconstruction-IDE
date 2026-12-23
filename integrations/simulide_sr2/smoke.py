"""End-to-end AVR smoke test for a *built* managed SimulIDE 1.1.0-SR2.

This is deliberately NOT a mock runner. The baseline schematic comes from the
pinned SR2 checkout; the HEX programs are generated from a tiny, explicit set
of AVR opcodes so no Arduino toolchain is required. No D13/PB5 assumption is
embedded in the IDE: this test chooses PD2 as input and PB0/PB1 as outputs.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from core.emulator.simulide_automation import SimulIDEAutomation  # noqa: E402
from core.emulator.simulide_inspector import inspect_circuit  # noqa: E402

MCU = "mega328-109"
SOURCE = "Voltage Source-900"


def fixture(source_tree: Path, directory: Path) -> Path:
    original = source_tree / "resources/data/arduino/Uno/Uno.sim1"
    text = original.read_text(encoding="utf-8")
    removed = ('<item itemtype="Connector" uid="connector-218" '
               'startpinid="mega328-109-PORTD2" endpinid="Tunnel-37-pin" '
               'pointList="-308,-344,-316,-344" />')
    if text.count(removed) != 1 or text.count("</circuit>") != 1:
        raise ValueError("Pinned Uno.sim1 changed; update fixture rather than guessing pins")
    text = text.replace(removed, "")
    voltage = (f'<item itemtype="Voltage Source" CircId="{SOURCE}" mainComp="false" '
               'ShowProp="MaxValue" Show_id="true" Show_Val="true" Pos="-400,-400" '
               'rotation="0" hflip="1" vflip="1" label="Controlled PD2" '
               'idLabPos="-32,-48" labelrot="0" valLabPos="0,30" valLabRot="0" '
               'Running="true" Value_Volt="0 V" MaxValue="5 V" />')
    wire = (f'<item itemtype="Connector" uid="connector-900" '
            f'startpinid="{SOURCE}-outPin" endpinid="{MCU}-PORTD2" '
            'pointList="-372,-384,-308,-344" />')
    text = text.replace("</circuit>", voltage + "\n" + wire + "\n</circuit>")
    result = directory / "circuit.sim1"
    result.write_text(text, encoding="utf-8")
    inventory = inspect_circuit(result)
    assert MCU in {m["CircId"] for m in inventory["mcus"]}
    assert {f"{SOURCE}-outPin", f"{MCU}-PORTD2"} <= {
        pin for net in inventory["nets"] for pin in net["pins"]}
    return result


def ldi(register: int, value: int) -> int:
    assert 16 <= register <= 31 and 0 <= value <= 255
    return 0xE000 | ((value & 0xF0) << 4) | ((register - 16) << 4) | (value & 0x0F)


def out(port: int, register: int) -> int:
    assert 0 <= port <= 0x3F and 0 <= register <= 31
    return 0xB800 | ((port & 0x30) << 5) | (register << 4) | (port & 0x0F)


def program(inverted: bool) -> bytes:
    # DDRB bits 0 and 1 output. PIND bit 2 decides PORTB[1:0].
    # 0: ldi r16,3; 1: out DDRB,r16; 2: in r17,PIND; 3: sbrs r17,2
    # 4: rjmp low; 5: ldi r16, high; 6: out PORTB,r16; 7: rjmp loop
    # 8: ldi r16, low; 9: out PORTB,r16; 10: rjmp loop.
    words = [ldi(16, 3), out(0x04, 16), 0xB000 | (17 << 4) | 0x09,
             0xFE00 | (17 << 4) | 2, 0xC003, ldi(16, 0 if inverted else 3),
             out(0x05, 16), 0xCFFA, ldi(16, 3 if inverted else 0),
             out(0x05, 16), 0xCFF7]
    return b"".join(word.to_bytes(2, "little") for word in words)


def write_hex(path: Path, data: bytes) -> None:
    def line(address: int, segment: bytes) -> str:
        payload = bytes([len(segment), address >> 8, address & 255, 0]) + segment
        return ":" + payload.hex().upper() + f"{(-sum(payload)) & 255:02X}"
    path.write_text("\n".join(line(i, data[i:i+16]) for i in range(0, len(data), 16))
                    + "\n:00000001FF\n", encoding="ascii")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-tree", required=True, type=Path, help="Pinned SR2 source checkout")
    parser.add_argument("--runner", required=True, type=Path, help="Built managed SimulIDE executable")
    parser.add_argument("--output", type=Path, help="Keep fixture/HEX/reports here (otherwise temporary)")
    args = parser.parse_args()
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        run(args)
    else:
        with tempfile.TemporaryDirectory(prefix="simulide-avr-smoke-") as temporary:
            args.output = Path(temporary)
            run(args)


def run(args: argparse.Namespace) -> None:
    circuit = fixture(args.source_tree, args.output)
    normal = args.output / "normal.hex"
    inverse = args.output / "inverse.hex"
    write_hex(normal, program(False))
    write_hex(inverse, program(True))
    scenario = {"duration_s": 0.006, "tolerance_s": 0.00002,
                "inputs": [{"time_s": 0, "pinid": f"{SOURCE}-outPin", "value": 0},
                           {"time_s": 0.002, "pinid": f"{SOURCE}-outPin", "value": 1},
                           {"time_s": 0.004, "pinid": f"{SOURCE}-outPin", "value": 0}],
                "channels": {f"{MCU}-PORTB0": f"{MCU}-PORTB0",
                             f"{MCU}-PORTB1": f"{MCU}-PORTB1"}}
    runner = SimulIDEAutomation(args.runner, timeout_s=120)
    same = runner.verify(circuit, MCU, "atmega328p", normal, normal, scenario, args.output / "same")
    first = same["report"]
    if not first["matched_observations"]:
        raise AssertionError("identical HEX runs differed: " + str(same["report_path"]))
    for channel in scenario["channels"]:
        signal = first["original"]["signals"][channel]
        if len(signal["edges"]) < 2:
            raise AssertionError("input did not toggle observed channel: " + channel)
    different = runner.verify(circuit, MCU, "atmega328p", normal, inverse,
                              scenario, args.output / "different")
    if different["report"]["matched_observations"]:
        raise AssertionError("different firmware was falsely reported as matching")
    print(json.dumps({"same_report": same["report_path"],
                      "different_report": different["report_path"],
                      "channels": list(scenario["channels"])}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
