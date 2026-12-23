from pathlib import Path

import pytest

from core.emulator.simulide_trace import TraceError, read_digital_trace, compare_digital_traces


def write_trace(tmp_path: Path, name: str, data: str) -> Path:
    path = tmp_path / name
    path.write_text(data, encoding="utf-8")
    return path


def test_same_blink_with_sampling_density_differences(tmp_path):
    a = write_trace(tmp_path, "a.csv", "time_s,level\n0,0\n0.5,1\n1,0\n1.5,1\n2,0\n")
    b = write_trace(tmp_path, "b.csv", "time_s,level\n1,0\n1.3,0\n1.503,1\n2.001,0\n2.502,1\n3,0\n")
    report = compare_digital_traces(a, b, 0.01)
    assert report["matched_observations"] and not report["equivalence_proven"]
    assert len(report["original"]["edges"]) == 4
    assert report["mismatch_count"] == 0


def test_burst_is_detected(tmp_path):
    a = write_trace(tmp_path, "a.csv", "0,0\n0.5,1\n1,0\n2,0\n")
    b = write_trace(tmp_path, "b.csv", "0,0\n0.5,1\n0.6,0\n0.7,1\n0.8,0\n2,0\n")
    report = compare_digital_traces(a, b)
    assert report["mismatch_count"] >= 1
    assert {m.get("field") for m in report["mismatches"]} >= {"edge_count"}


def test_shift_and_drift_detected(tmp_path):
    a = write_trace(tmp_path, "a.csv", "0,0\n0.5,1\n1,0\n2,0\n")
    b = write_trace(tmp_path, "b.csv", "4,0\n4.7,1\n5,0\n6,0\n")
    assert compare_digital_traces(a, b, 0.01)["mismatch_count"] == 1


def test_constant_traces_are_inconclusive(tmp_path):
    a = write_trace(tmp_path, "a.csv", "time_s,level\n0,0\n1,0\n")
    report = compare_digital_traces(a, a)
    assert report["inconclusive"] and not report["matched_observations"]


@pytest.mark.parametrize("text", [
    "time_s,level\n0,0\n0,1\n", "0,0\nNaN,1\n", "0,0\ninf,1\n",
    "0,0\n1,2\n", "0,0\n-1,1\n", "0,0\n1,1,extra\n", "time_s,level\n0,0\n",
])
def test_malformed_csv_is_rejected(tmp_path, text):
    trace = write_trace(tmp_path, "bad.csv", text)
    with pytest.raises(TraceError):
        read_digital_trace(trace)


def test_tolerance_bounds_are_enforced(tmp_path):
    a = write_trace(tmp_path, "a.csv", "0,0\n1,1\n")
    with pytest.raises(TraceError):
        compare_digital_traces(a, a, float("nan"))
