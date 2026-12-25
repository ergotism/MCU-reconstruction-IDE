"""Test-only UART0 terminal on the pinned Uno SimulIDE circuit."""
from __future__ import annotations

from pathlib import Path

from core.emulator.simulide_inspector import inspect_circuit

MCU = "mega328-109"
TERM = "SerialTerm-902"


def fixture(source_tree: Path, output: Path) -> Path:
    original = source_tree / "resources/data/arduino/Uno/Uno.sim1"
    text = original.read_text(encoding="utf-8")
    old = [
        '<item itemtype="Connector" uid="connector-216" startpinid="mega328-109-PORTD0" '
        'endpinid="Tunnel-39-pin" pointList="-308,-360,-316,-360" />',
        '<item itemtype="Connector" uid="connector-217" startpinid="mega328-109-PORTD1" '
        'endpinid="Tunnel-38-pin" pointList="-308,-352,-316,-352" />',
    ]
    if any(text.count(wire) != 1 for wire in old) or text.count("</circuit>") != 1:
        raise ValueError("Pinned Uno UART0 connections changed; refuse to guess the wiring")
    for wire in old:
        text = text.replace(wire, "")
    terminal = (f'<item itemtype="SerialTerm" CircId="{TERM}" mainComp="false" '
                'Show_id="false" Show_Val="false" Pos="-400,-364" rotation="0" '
                'hflip="-1" vflip="1" label="UART0 test" idLabPos="-20,-32" '
                'valLabPos="-16,20" valLabRot="0" Baudrate="115200 _Bauds" '
                'DataBits="8 _Bits" StopBits="1 _Bits" SerialMon="false" />')
    wires = [
        f'<item itemtype="Connector" uid="connector-902" startpinid="{TERM}-pin0" '
        f'endpinid="{MCU}-PORTD0" pointList="-384,-372,-308,-360" />',
        f'<item itemtype="Connector" uid="connector-903" startpinid="{TERM}-pin1" '
        f'endpinid="{MCU}-PORTD1" pointList="-384,-356,-308,-352" />',
    ]
    output.mkdir(parents=True, exist_ok=True)
    circuit = output / "circuit.sim1"
    circuit.write_text(text.replace("</circuit>", terminal + "\n" + "\n".join(wires) + "\n</circuit>"),
                       encoding="utf-8")
    info = inspect_circuit(circuit)
    for terminal_pin, mcu_pin in (("pin0", "PORTD0"), ("pin1", "PORTD1")):
        if not any({f"{TERM}-{terminal_pin}", f"{MCU}-{mcu_pin}"} <= set(net["pins"])
                   for net in info["nets"]):
            raise ValueError("Uno UART0 terminal connection not confirmed")
    return circuit
