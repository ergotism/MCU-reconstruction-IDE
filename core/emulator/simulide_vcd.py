"""Bounded, offline digital VCD comparison for arbitrary SimulIDE circuits.

This consumes captured data only. It does NOT start/pause SimulIDE or claim
that a VCD is authentic, starts at reset, or covers all I/O of a firmware.
"""
from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path

_MAX_BYTES = 8 * 1024 * 1024
_MAX_LINES = 400_000
_MAX_SIGNALS = 128
_MAX_EDGES = 200_000
_TIMESCALE = re.compile(r"^(\d+)\s*(s|ms|us|ns|ps|fs)$", re.I)
_UNITS = {"s": 1.0, "ms": 1e-3, "us": 1e-6, "ns": 1e-9, "ps": 1e-12, "fs": 1e-15}


class VcdError(ValueError):
    pass


def read_vcd(path: str | Path) -> dict:
    file = Path(path).expanduser().resolve()
    if not file.is_file() or file.stat().st_size > _MAX_BYTES:
        raise VcdError("VCD отсутствует или превышает 8 МиБ.")
    raw = file.read_bytes()
    try:
        lines = raw.decode("utf-8-sig").splitlines()
    except UnicodeError as exc:
        raise VcdError("VCD должен быть в UTF-8.") from exc
    if len(lines) > _MAX_LINES:
        raise VcdError("Слишком много строк в VCD.")
    timescale = None
    scopes: list[str] = []
    by_id: dict[str, list[str]] = {}
    signals: dict[str, dict] = {}
    unsupported_signals: list[str] = []
    header_done = False
    collecting_timescale = False
    tick = 0
    last_tick = -1
    edges = 0
    for line in lines:
        text = line.strip()
        if not text:
            continue
        if not header_done:
            if collecting_timescale or text.startswith("$timescale"):
                content = text.replace("$timescale", "").replace("$end", "").strip()
                if content:
                    match = _TIMESCALE.fullmatch(content.replace(" ", ""))
                    if not match:
                        raise VcdError("Некорректный $timescale в VCD.")
                    timescale = int(match[1]) * _UNITS[match[2].lower()]
                collecting_timescale = "$end" not in text
                continue
            if text.startswith("$scope"):
                parts = text.split()
                if len(parts) < 4:
                    raise VcdError("Некорректная область $scope.")
                scopes.append(parts[2])
            elif text.startswith("$upscope"):
                if not scopes:
                    raise VcdError("Лишний $upscope.")
                scopes.pop()
            elif text.startswith("$var"):
                parts = text.split()
                if len(parts) < 6 or parts[-1] != "$end":
                    raise VcdError("Некорректная переменная $var.")
                try:
                    width = int(parts[2])
                except ValueError as exc:
                    raise VcdError("Некорректная ширина сигнала VCD.") from exc
                if width != 1:
                    if len(unsupported_signals) < _MAX_SIGNALS:
                        unsupported_signals.append(".".join([*scopes, parts[4]]))
                    continue
                name = ".".join([*scopes, parts[4]])
                if name in signals:
                    raise VcdError(f"Дублирующийся сигнал {name!r}.")
                if len(signals) >= _MAX_SIGNALS:
                    raise VcdError("Превышен предел 128 цифровых сигналов.")
                by_id.setdefault(parts[3], []).append(name)
                signals[name] = {"initial_level": None, "edges": [], "unknown": False}
            elif text.startswith("$enddefinitions"):
                header_done = True
            continue
        if text.startswith("#"):
            try:
                tick = int(text[1:])
            except ValueError as exc:
                raise VcdError("Некорректная метка времени VCD.") from exc
            if tick < last_tick or tick < 0:
                raise VcdError("Время VCD должно монотонно возрастать.")
            last_tick = tick
        elif text[0] in "01xXzZ" and len(text) > 1:
            value = text[0].lower()
            for name in by_id.get(text[1:], ()):
                signal = signals[name]
                if value not in "01":
                    signal["unknown"] = True
                    continue
                level = int(value)
                if signal["initial_level"] is None:
                    signal["initial_level"] = level
                    signal["start_tick"] = tick
                elif level != signal.get("last_level"):
                    signal["edges"].append([tick, level])
                    edges += 1
                    if edges > _MAX_EDGES:
                        raise VcdError("Превышен предел 200000 фронтов.")
                signal["last_level"] = level
        elif text.startswith("$") or text[0] in "bBrR":
            continue  # $dumpvars/$end or unsupported vectors/reals
        else:
            raise VcdError(f"Неизвестная строка VCD: {text[:80]}")
    if not header_done or timescale is None or not signals:
        raise VcdError("В VCD нет корректного timescale или цифровых сигналов.")
    for signal in signals.values():
        start = signal.pop("start_tick", 0)
        signal.pop("last_level", None)
        signal["edges"] = [[(t - start) * timescale, v] for t, v in signal["edges"]]
        signal["duration_s"] = (last_tick - start) * timescale if last_tick >= start else 0.0
    return {"path": str(file), "sha256": hashlib.sha256(raw).hexdigest(),
            "timescale_s": timescale, "signals": signals,
            "unsupported_signals": unsupported_signals}


def compare_vcd(original: str | Path, reconstructed: str | Path, *,
                tolerance_s: float = 0.01, signal_map: dict[str, str] | None = None) -> dict:
    """Compare observed scalar channels by name (or an explicit name mapping)."""
    if not math.isfinite(tolerance_s) or not 0 <= tolerance_s <= 60:
        raise VcdError("Допуск времени должен быть в диапазоне 0..60 секунд.")
    left = read_vcd(original)
    right = read_vcd(reconstructed)
    mapping = (signal_map if signal_map is not None else
               {name: name for name in left["signals"] if name in right["signals"]})
    if len(set(mapping.values())) != len(mapping.values()):
        raise VcdError("Сопоставление цифровых каналов неоднозначно.")
    if any(name not in left["signals"] or target not in right["signals"] for name, target in mapping.items()):
        raise VcdError("Сопоставление содержит отсутствующий цифровой канал.")
    missing_left = sorted(set(left["signals"]) - set(mapping))
    missing_right = sorted(set(right["signals"]) - set(mapping.values()))
    mismatches = []
    inconclusive_channels = []
    for source, target in mapping.items():
        a, b = left["signals"][source], right["signals"][target]
        if a["unknown"] or b["unknown"] or a["initial_level"] is None or b["initial_level"] is None:
            inconclusive_channels.append(source)
            continue
        if a["initial_level"] != b["initial_level"]:
            mismatches.append({"signal": source, "field": "initial_level", "original": a["initial_level"],
                               "reconstructed": b["initial_level"]})
        if abs(a["duration_s"] - b["duration_s"]) > tolerance_s:
            mismatches.append({"signal": source, "field": "duration_s", "original": a["duration_s"],
                               "reconstructed": b["duration_s"]})
        if len(a["edges"]) != len(b["edges"]):
            mismatches.append({"signal": source, "field": "edge_count", "original": len(a["edges"]),
                               "reconstructed": len(b["edges"])})
        for index, ((ta, va), (tb, vb)) in enumerate(zip(a["edges"], b["edges"])):
            if va != vb or abs(ta - tb) > tolerance_s:
                mismatches.append({"signal": source, "edge": index + 1, "original_time_s": ta,
                                   "reconstructed_time_s": tb, "original_level": va, "reconstructed_level": vb})
        if not a["edges"] and not b["edges"]:
            inconclusive_channels.append(source)  # no observed activity, not a pass
    inconclusive = bool(inconclusive_channels or missing_left or missing_right or not mapping or
                        left["unsupported_signals"] or right["unsupported_signals"])
    return {"format": "simulide-vcd-comparison-v1", "original": left, "reconstructed": right,
            "signal_map": mapping, "uncompared_original": missing_left, "uncompared_reconstructed": missing_right,
            "inconclusive_channels": inconclusive_channels, "inconclusive": inconclusive,
            "tolerance_s": tolerance_s, "mismatches": mismatches, "mismatch_count": len(mismatches),
            "matched_observations": not mismatches and not inconclusive, "equivalence_proven": False,
            "scope_note": "Only captured digital channels were compared. Stimuli, circuit, reset alignment, VCD provenance and unobserved I/O are not verified."}
