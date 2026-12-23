"""Read-only, bounded inventory of a saved SimulIDE circuit.

No attempt is made to infer a real board from firmware, or to query the
running simulator. Connector endpoints are literal IDs from the circuit file.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
from pathlib import Path
import re

from core.emulator.simulide_controller import _ITEM, _attributes, _read_circuit, _mcu_entries

_ROOT = re.compile(r"<circuit\s[^\r\n]*?>")
_MAX_ITEMS = 20_000
_MAX_CONNECTORS = 50_000


def inspect_circuit(path: str | Path) -> dict:
    text = _read_circuit(path)
    root = _ROOT.search(text)
    circuit_props = _attributes(root.group()) if root else {}
    items: dict[str, dict] = {}
    wires = []
    types: Counter[str] = Counter()
    warnings: list[str] = []
    for match in _ITEM.finditer(text):
        attrs = _attributes(match.group())
        kind = attrs.get("itemtype", "")
        if not kind:
            continue
        if kind == "Connector":
            types[kind] += 1
            if len(wires) >= _MAX_CONNECTORS:
                raise ValueError("Слишком много соединений в схеме.")
            start, end = attrs.get("startpinid", ""), attrs.get("endpinid", "")
            if start and end:
                wires.append({"id": attrs.get("uid") or attrs.get("CircId", ""),
                              "startpinid": start, "endpinid": end})
            else:
                warnings.append("Соединение без пары идентификаторов контактов.")
            continue
        if len(items) >= _MAX_ITEMS:
            raise ValueError("Слишком много компонентов в схеме.")
        ident = attrs.get("CircId") or attrs.get("objectName", "")
        if not ident:
            warnings.append(f"Компонент {kind} без CircId/objectName.")
            continue
        if ident in items:
            warnings.append(f"Дублирующийся идентификатор компонента: {ident}.")
            continue
        types[kind] += 1
        # Preserve the actual property names, including EEPROM/fuses, but not
        # unbounded inline data in a GUI report. The source file is untouched.
        properties = {key: value if len(value) <= 1024 else {
                          "length": len(value), "sha256": hashlib.sha256(value.encode("utf-8")).hexdigest()}
                      for key, value in attrs.items() if key not in
                      {"itemtype", "CircId", "objectName", "label", "Pos", "x", "y"}}
        items[ident] = {"id": ident, "type": kind, "label": attrs.get("label", ident),
                        "properties": properties}

    # The closest component-ID prefix owns the pin: "Uno-13-13" belongs to
    # "Uno-13", NOT to a prefix "Uno". Unknown endpoints remain unclassified.
    def owner(pin: str) -> str:
        prefix = pin
        while "-" in prefix:
            prefix = prefix.rsplit("-", 1)[0]
            if prefix in items:
                return prefix
        return ""

    parent: dict[str, str] = {}
    def find(x: str) -> str:
        parent.setdefault(x, x)
        if parent[x] != x:
            parent[x] = find(parent[x])
        return parent[x]

    def join(x: str, y: str) -> None:
        parent[find(x)] = find(y)

    nodes: dict[str, list[str]] = defaultdict(list)
    for wire in wires:
        a, b = wire["startpinid"], wire["endpinid"]
        join(a, b)
        for pin in (a, b):
            component = owner(pin)
            if component and items[component]["type"] == "Node":
                nodes[component].append(pin)
    for pins in nodes.values():
        for pin in pins[1:]:
            join(pins[0], pin)
    grouped: dict[str, set[str]] = defaultdict(set)
    for pin in parent:
        grouped[find(pin)].add(pin)
    nets = [{"pins": sorted(pins), "components": sorted({owner(p) for p in pins if owner(p)})}
            for pins in grouped.values()]
    nets.sort(key=lambda net: net["pins"][0])

    mcus = []
    for _, attrs in _mcu_entries(text):
        ident = attrs.get("CircId") or attrs.get("objectName", "")
        firmware = attrs.get("Program", "")
        firmware_path = Path(firmware)
        if firmware and not firmware_path.is_absolute():
            firmware_path = Path(path).resolve().parent / firmware_path
        mcus.append({"CircId": ident, "id": attrs.get("id", ""),
                     "label": attrs.get("label", ""), "model": attrs.get("model", ""),
                     "Frequency": attrs.get("Frequency", attrs.get("Mhz", "")),
                     "Program": firmware, "firmware_present": firmware_path.is_file() if firmware else False,
                     "Auto_Load": attrs.get("Auto_Load", ""),
                     "configuration": {
                         key: value if len(value) <= 1024 else {
                             "length": len(value), "sha256": hashlib.sha256(value.encode("utf-8")).hexdigest()}
                         for key, value in attrs.items() if key not in {
                             "itemtype", "CircId", "objectName", "label", "Pos", "x", "y",
                             "model", "inner_mcu_id"}}})
    mcu_pins = {}
    for mcu in mcus:
        ident = mcu["CircId"]
        mcu_pins[ident] = [
            {"pinid": pin, "pin": pin[len(ident) + 1:],
             "net_pins": [p for p in net["pins"] if p != pin],
             "net_components": [c for c in net["components"] if c != ident]}
            for net in nets for pin in net["pins"] if owner(pin) == ident
        ]
    net_by_pin = {pin: index for index, net in enumerate(nets) for pin in net["pins"]}
    nets_by_component: dict[str, set[int]] = defaultdict(set)
    for index, net in enumerate(nets):
        for component in net["components"]:
            nets_by_component[component].add(index)
    observations = []
    targets = {"Led", "Probe", "Oscope", "Oscilloscope", "SerialTerm"}
    passive = {"Resistor", "Amperimeter"}  # only known two-terminal pass-through parts
    for ident, pins in mcu_pins.items():
        for pin in pins:
            label = pin["pin"]
            if re.match(r"^(?:GND|VCC|5V|3V3|VIN|RESET)", label, re.I):
                continue  # power/reset contacts are not observations of MCU output
            base_net = net_by_pin.get(pin["pinid"])
            if base_net is None:
                continue
            queue = [(base_net, ())]
            visited = {base_net}
            seen_targets = set()
            while queue:
                net_id, via = queue.pop(0)
                for component in nets[net_id]["components"]:
                    kind = items[component]["type"]
                    if kind in targets and component not in seen_targets:
                        seen_targets.add(component)
                        observations.append({"mcu": ident, "pin": label, "component": component,
                                             "type": kind, "path": ("via " + ", ".join(via)) if via else "same net"})
                    if kind in passive and len(via) < 2 and len(nets_by_component[component]) == 2:
                        for other_net in nets_by_component[component] - {net_id}:
                            if other_net not in visited:
                                visited.add(other_net)
                                queue.append((other_net, (*via, component)))
                if len(observations) >= 1000:
                    warnings.append("Список подсказок ограничен 1000 записями.")
                    break
    return {"format": "simulide-circuit-inventory-v1", "path": str(Path(path).resolve()),
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "circuit": circuit_props, "mcus": mcus, "component_counts": dict(sorted(types.items())),
            "components": list(items.values()), "connectors": wires, "nets": nets,
            "mcu_pins": mcu_pins, "observation_hints": observations,
            "warnings": list(dict.fromkeys(warnings)),
            "scope_note": "Static circuit-file inventory only; pin labels do not prove electrical behavior or runtime values."}


def discover_example_circuits(executable: str | Path, *, limit: int = 100) -> list[Path]:
    """Find *example* schematics beside an installed SimulIDE, not the user's board."""
    app = Path(executable)
    if not app.is_file():
        return []
    roots = [app.parent / "examples", app.parent.parent / "examples",
             app.parent.parent / "share" / "simulide" / "examples"]
    found = []
    for root in roots:
        if not root.is_dir():
            continue
        for folder in (root / "Arduino", root / "Avr"):
            if not folder.is_dir():
                continue
            for path in folder.glob("*/*"):
                if path.is_file() and path.suffix.lower() in {".sim1", ".simu"}:
                    found.append(path)
                    if len(found) >= limit:
                        return sorted(set(found))
    return sorted(set(found))


def discover_circuits(project_dir: str | Path, *, limit: int = 1000) -> list[Path]:
    """Find local project circuit files only, never scan arbitrary disk/install trees."""
    base = Path(project_dir)
    if not base.is_dir():
        return []
    found = []
    # The project and up to two nested subdirectories; exclude generated copies.
    for pattern in ("*.sim1", "*.simu", "*/*.sim1", "*/*.simu", "*/*/*.sim1", "*/*/*.simu"):
        for path in base.glob(pattern):
            if "verification" in path.relative_to(base).parts or not path.is_file():
                continue
            found.append(path)
            if len(found) >= limit:
                return sorted(set(found))
    return sorted(set(found))
