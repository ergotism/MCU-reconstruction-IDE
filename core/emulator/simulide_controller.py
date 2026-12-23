"""SimulIDE 1.1.0-SR2 circuit-file adapter (no remote-control protocol).

SR2 accepts a circuit filename as a command-line argument. Its .sim1/.simu
format is line-oriented: keep every line intact except the selected MCU's
Program and Auto_Load attributes. Never edit the user's original circuit.
"""
from __future__ import annotations

import hashlib
import html
import re
import struct
import subprocess
import sys
from pathlib import Path

from core.hex_utils import load_intel_hex


class SimulIDEError(RuntimeError):
    pass


_ITEM = re.compile(r"<item\s[^\r\n]*?/?>")
_ATTR = re.compile(r'([\w-]+)="([^"]*)"')
_MAIN_PROPS = re.compile(r"<mainCompProps\s[^\r\n]*?/?>")
# Known SimulIDE names, not an inferred pinout. An unknown MCU is rejected.
_MCU_NAMES = {
    "atmega328p": {"mega328", "atmega328", "atmega328p", "arduino uno", "arduino nano"},
    "atmega168": {"mega168", "atmega168", "arduino mini"},
    "atmega2560": {"mega2560", "atmega2560", "arduino mega"},
    "atmega32u4": {"atmega32u4", "mega32u4", "arduino leonardo"},
}
_LEGACY_MCU_NAMES = set().union(*_MCU_NAMES.values())


def _attributes(tag: str) -> dict[str, str]:
    return {key: html.unescape(value) for key, value in _ATTR.findall(tag)}


def _read_circuit(path: str | Path) -> str:
    file = Path(path).expanduser().resolve()
    if not file.is_file() or file.suffix.lower() not in {".sim1", ".simu"}:
        raise SimulIDEError("Выберите существующую схему SimulIDE (.sim1 или .simu).")
    if file.stat().st_size > 16 * 1024 * 1024:
        raise SimulIDEError("Схема слишком велика (максимум 16 МиБ).")
    try:
        text = file.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise SimulIDEError(f"Не удалось прочитать схему: {exc}") from exc
    if not re.search(r"<circuit\s", text):
        raise SimulIDEError("Файл не похож на схему SimulIDE.")
    return text


def _is_mcu(attrs: dict[str, str]) -> bool:
    kind = attrs.get("itemtype", "").lower()
    return kind in {"mcu", "arduino"} or kind in _LEGACY_MCU_NAMES


def _circuit_id(attrs: dict[str, str]) -> str:
    return attrs.get("CircId") or attrs.get("objectName", "")


def _mcu_entries(text: str) -> list[tuple[re.Match[str], dict[str, str]]]:
    """Return editable MCU property tags and visible component metadata.

    SimulIDE 1.1 boards may be Subcircuits: their firmware is in the child
    <mainCompProps>, *not* on the <item> opening tag. Never edit the wrapper.
    """
    entries = []
    for item in _ITEM.finditer(text):
        attrs = _attributes(item.group())
        if _is_mcu(attrs):
            entries.append((item, attrs))
        elif attrs.get("itemtype", "").lower() == "subcircuit" and not item.group().endswith("/>"):
            end = text.find("</item>", item.end())
            if end < 0:
                continue
            child = _MAIN_PROPS.search(text, item.end(), end)
            if child:
                props = _attributes(child.group())
                model_id = props.get("MainCompId") or (props.get("CircId") if props.get("itemtype", "").lower() == "mcu" else "")
                if model_id:
                    entries.append((child, {
                        **attrs, **props,
                        "CircId": _circuit_id(attrs),  # connector IDs refer to wrapper
                        "itemtype": attrs["itemtype"],
                        "model": model_id.rsplit("-", 1)[0].split("_")[-1],
                        "inner_mcu_id": model_id,
                    }))
    return entries


def list_mcus(circuit: str | Path) -> list[dict[str, str]]:
    text = _read_circuit(circuit)
    found = []
    for _, attrs in _mcu_entries(text):
        found.append({"CircId": _circuit_id(attrs), "id": attrs.get("id", ""),
                      "label": attrs.get("label", ""), "model": attrs.get("model", ""),
                      "Frequency": attrs.get("Frequency", attrs.get("Mhz", "")),
                      "Program": attrs.get("Program", ""), "Auto_Load": attrs.get("Auto_Load", "")})
    return found


def _select(text: str, circ_id: str, expected_mcu: str) -> tuple[re.Match[str], dict[str, str]]:
    matches = [(match, attrs) for match, attrs in _mcu_entries(text) if _circuit_id(attrs) == circ_id]
    if len(matches) != 1:
        raise SimulIDEError(f"MCU с CircId={circ_id!r} не найден или неоднозначен в схеме.")
    match, attrs = matches[0]
    names = {attrs.get("id", "").lower(), attrs.get("label", "").lower(),
             attrs.get("model", "").lower(), attrs.get("itemtype", "").lower(),
             circ_id.rsplit("-", 1)[0].lower()}
    expected = expected_mcu.lower()
    allowed = _MCU_NAMES.get(expected, {expected, expected.removesuffix("p"),
                                         expected.removeprefix("at"),
                                         expected.removeprefix("at").removesuffix("p")})
    if not names & allowed:
        raise SimulIDEError(
            f"В схеме MCU {circ_id!r} ({attrs.get('model') or attrs.get('id') or attrs.get('label')}); "
            f"проект ожидает {expected_mcu}. Выберите подходящую схему/MCU."
        )
    return match, attrs


def frequency_hz(value: str) -> int | None:
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(MHz|kHz|Hz)?\s*", value, re.I)
    if not match:
        return None
    return round(float(match[1]) * {"mhz": 1_000_000, "khz": 1_000, "hz": 1}[(match[2] or "MHz").lower()])


def _set_attr(tag: str, name: str, value: str) -> str:
    escaped = html.escape(value, quote=True)
    pattern = re.compile(r'(?<![\w-])' + re.escape(name) + r'="[^"]*"')
    replacement = f'{name}="{escaped}"'
    if pattern.search(tag):
        return pattern.sub(lambda _: replacement, tag, count=1)
    return tag[:-2] + " " + replacement + tag[-2:] if tag.endswith("/>") else tag[:-1] + " " + replacement + ">"


def prepare_circuit(circuit: str | Path, circ_id: str, firmware: str | Path,
                    expected_mcu: str, output: str | Path) -> dict:
    """Create an isolated circuit pointing at an absolute HEX; does not run simulation."""
    text = _read_circuit(circuit)
    match, selected_attrs = _select(text, circ_id, expected_mcu)
    fw = Path(firmware).expanduser().resolve()
    if not fw.is_file() or fw.suffix.lower() not in {".hex", ".ihx"}:
        raise SimulIDEError("Для SimulIDE выберите существующий HEX/IHX файл.")
    target = Path(output)
    if target.resolve() == Path(circuit).resolve():
        raise SimulIDEError("Нельзя перезаписать исходную схему.")
    # Validate untrusted firmware before handing its path to an external process.
    image, _ = load_intel_hex(fw, max_span_bytes=16 * 1024 * 1024)
    digest = hashlib.sha256()
    for address, value in sorted(image.todict().items()):
        digest.update(struct.pack("<IB", address, value))
    warnings = []
    # Rebase firmware paths of other MCUs: the copy lives in a different folder.
    # Keep all unknown peripheral resource properties untouched, and warn below.
    for item, attrs in reversed(_mcu_entries(text)):
        tag = item.group()
        if item.start() == match.start():
            tag = _set_attr(tag, "Program", fw.as_posix())
            if "CircId" in selected_attrs:  # 1.x property; older .simu stores Program only
                tag = _set_attr(tag, "Auto_Load", "true")
        elif attrs.get("Program"):
            old = Path(attrs["Program"])
            if not old.is_absolute():
                resolved = (Path(circuit).resolve().parent / old).resolve()
                if resolved.is_file():
                    tag = _set_attr(tag, "Program", resolved.as_posix())
                else:
                    warnings.append(f"Файл второго MCU не найден: {attrs['Program']}")
        text = text[:item.start()] + tag + text[item.end():]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return {"circuit": str(target.resolve()), "firmware": str(fw),
            "firmware_sha256": hashlib.sha256(fw.read_bytes()).hexdigest(),
            "flash_sha256": digest.hexdigest(), "mcu": expected_mcu,
            "circ_id": circ_id, "frequency": (selected_attrs.get("Frequency") or selected_attrs.get("Mhz", "")),
            "warnings": list(reversed(warnings))}


def launch_circuit(executable: str | Path, circuit: str | Path) -> None:
    app = Path(executable).expanduser().resolve()
    if not app.is_file():
        raise SimulIDEError("Укажите существующий simulide.exe в настройках.")
    flags = 0x00000008 if sys.platform == "win32" else 0  # DETACHED_PROCESS
    try:
        subprocess.Popen([str(app), str(Path(circuit).resolve())], cwd=str(app.parent),
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, close_fds=(sys.platform != "win32"),
                         creationflags=flags)
    except OSError as exc:
        raise SimulIDEError(f"Не удалось запустить SimulIDE: {exc}") from exc
