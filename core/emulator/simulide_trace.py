"""Offline comparison of explicitly captured digital-pin traces.

This does not drive SimulIDE or attest that a CSV came from its simulation.
CSV format: time_s,level; rows at transitions or sampled points. First row
sets the initial level; later repeated levels are ignored.
"""
from __future__ import annotations

import csv
import hashlib
import math
from pathlib import Path


MAX_TRACE_BYTES = 2 * 1024 * 1024
MAX_TRACE_ROWS = 20_000


class TraceError(ValueError):
    pass


def read_digital_trace(path: str | Path) -> dict:
    file = Path(path).expanduser().resolve()
    if not file.is_file() or file.stat().st_size > MAX_TRACE_BYTES:
        raise TraceError("CSV-трасса не найдена или превышает 2 МиБ.")
    raw = file.read_bytes()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError as exc:
        raise TraceError("Трасса должна быть в UTF-8.") from exc
    rows = csv.reader(text.splitlines(), strict=True)
    start, previous_time, previous_level = None, None, None
    edges: list[tuple[float, int]] = []
    count = 0
    try:
        for row in rows:
            if not row or (row[0].strip().startswith("#")):
                continue
            if count == 0 and [v.strip().lower() for v in row] == ["time_s", "level"]:
                continue
            count += 1
            if count > MAX_TRACE_ROWS:
                raise TraceError("Слишком много строк в трассе.")
            if len(row) != 2 or row[1].strip() not in {"0", "1"}:
                raise TraceError(f"Строка {count}: ожидается time_s,level (0 или 1).")
            try:
                moment = float(row[0].strip())
            except ValueError as exc:
                raise TraceError(f"Строка {count}: время должно быть числом в секундах.") from exc
            if not math.isfinite(moment) or moment < 0 or (previous_time is not None and moment <= previous_time):
                raise TraceError(f"Строка {count}: время должно возрастать и быть конечным неотрицательным числом.")
            level = int(row[1])
            if start is None:
                start = moment
                previous_level = level
                initial = level
            elif level != previous_level:
                edges.append((moment - start, level))
                previous_level = level
            previous_time = moment
    except csv.Error as exc:
        raise TraceError(f"Повреждённый CSV: {exc}") from exc
    if count < 2:
        raise TraceError("Трасса должна содержать минимум два отсчёта.")
    return {"path": str(file), "sha256": hashlib.sha256(raw).hexdigest(),
            "initial_level": initial, "duration_s": previous_time - start,
            "sample_count": count, "edges": edges}


def compare_digital_traces(original: str | Path, reconstructed: str | Path,
                           tolerance_s: float = 0.01) -> dict:
    """Compare levels and transition timestamps, without clock rescaling.

    Time zero is the first CSV row in each trace. Users must align captures to
    the same reset/trigger; otherwise the result is inconclusive, not proof.
    """
    if not math.isfinite(tolerance_s) or tolerance_s < 0 or tolerance_s > 60:
        raise TraceError("Допуск времени должен быть в диапазоне 0..60 секунд.")
    left = read_digital_trace(original)
    right = read_digital_trace(reconstructed)
    mismatches = []
    if left["initial_level"] != right["initial_level"]:
        mismatches.append({"field": "initial_level", "original": left["initial_level"],
                           "reconstructed": right["initial_level"]})
    if abs(left["duration_s"] - right["duration_s"]) > tolerance_s:
        mismatches.append({"field": "duration_s", "original": left["duration_s"],
                           "reconstructed": right["duration_s"]})
    if len(left["edges"]) != len(right["edges"]):
        mismatches.append({"field": "edge_count", "original": len(left["edges"]),
                           "reconstructed": len(right["edges"])})
    for index, ((ta, la), (tb, lb)) in enumerate(zip(left["edges"], right["edges"])):
        if la != lb or abs(ta - tb) > tolerance_s:
            mismatches.append({"edge": index + 1, "original_time_s": ta, "original_level": la,
                               "reconstructed_time_s": tb, "reconstructed_level": lb,
                               "delta_s": tb - ta})
    # A short recording with no transitions is not evidence that blinking matches.
    inconclusive = (not left["edges"] and not right["edges"])
    return {"format": "simulide-digital-trace-v1", "original": left, "reconstructed": right,
            "tolerance_s": tolerance_s, "mismatches": mismatches,
            "mismatch_count": len(mismatches), "matched_observations": not mismatches and not inconclusive,
            "inconclusive": inconclusive, "equivalence_proven": False,
            "scope_note": "Only captured digital levels and edges were compared. CSV provenance, reset alignment and other pins are not verified."}
