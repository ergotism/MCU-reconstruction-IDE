"""Headless worker contract for isolated SimulIDE preparation and evidence."""
import json
from pathlib import Path

from gui.pipeline_worker import PipelineWorker


def test_compare_generates_distinct_circuits_and_static_flash_manifest(tmp_path):
    template = tmp_path / "circuit.sim1"
    template.write_text('<circuit version="1.1.0-SR2">\n'
                        '<item itemtype="MCU" CircId="mega328-1" id="mega328" Frequency="16 MHz" />\n'
                        '</circuit>\n')
    orig, reasm, recon = [tmp_path / name for name in ("original.hex", "reasm.hex", "recon.hex")]
    orig.write_text(":0100000000FF\n:00000001FF\n")
    reasm.write_text(":0100000000FF\r\n:00000001FF\r\n")
    recon.write_text(":0100000001FE\n:00000001FF\n")
    out = tmp_path / "evidence"

    def run():
        worker = PipelineWorker("simulide_compare", circuit=template, circ_id="mega328-1",
                                original_hex=orig, reasm_hex=reasm, reconstructed_hex=recon,
                                mcu_type="atmega328p", f_cpu=16_000_000, output_dir=out)
        result, errors = [], []
        worker.result_ready.connect(result.append)
        worker.error.connect(errors.append)
        worker.run()
        assert not errors
        return result[0]["result"]

    first, second = run(), run()
    assert first["manifest"] != second["manifest"]
    manifest = json.loads(Path(first["manifest"]).read_text())
    assert manifest["flash_equal"] == {"original_vs_reconstructed": False, "original_vs_reasm": True}
    assert manifest["simulation_observed"] is False
    assert manifest["equivalence_proven"] is False
    assert len({r["flash_sha256"] for r in manifest["runs"]}) == 2
    assert all(Path(r["circuit"]).is_file() for r in first["runs"])
    assert template.read_text().count("Program=") == 0


def test_generic_vcd_worker_reports_all_signals(tmp_path):
    header = ('$timescale 1 ms $end\n$scope module dut $end\n'
              '$var wire 1 ! OUT_A $end\n$var wire 1 @ OUT_B $end\n'
              '$upscope $end\n$enddefinitions $end\n')
    orig, recon = tmp_path / "orig.vcd", tmp_path / "recon.vcd"
    orig.write_text(header + '#0\n0!\n0@\n#20\n1!\n#21\n1@\n#100\n')
    recon.write_text(header + '#0\n0!\n0@\n#20\n1!\n#31\n1@\n#100\n')
    path = tmp_path / "report.json"
    worker = PipelineWorker("simulide_vcd_compare", original_vcd=orig, reconstructed_vcd=recon,
                            tolerance_s=0.001, report_path=path)
    results, errors = [], []
    worker.result_ready.connect(results.append)
    worker.error.connect(errors.append)
    worker.run()
    assert not errors
    report = json.loads(path.read_text())
    assert report["format"] == "simulide-vcd-comparison-v1"
    assert report["mismatches"][0]["signal"] == "dut.OUT_B"
    assert results[0]["result"]["report"]["equivalence_proven"] is False


def test_inventory_worker_writes_read_only_report(tmp_path):
    circuit = tmp_path / "blink.sim1"
    circuit.write_text('<circuit version="1.1.0-SR2">\n'
                       '<item itemtype="MCU" CircId="mega328-1" Frequency="16 MHz" />\n'
                       '<item itemtype="Led" CircId="Led-2" />\n</circuit>\n')
    report_path = tmp_path / "inventory.json"
    worker = PipelineWorker("simulide_inventory", circuit=circuit, report_path=report_path)
    results, errors = [], []
    worker.result_ready.connect(results.append)
    worker.error.connect(errors.append)
    worker.run()
    assert not errors
    assert json.loads(report_path.read_text())["component_counts"] == {"Led": 1, "MCU": 1}
    assert results[0]["result"]["inventory"]["mcus"][0]["CircId"] == "mega328-1"
    assert 'Program=' not in circuit.read_text()


def test_trace_worker_writes_report_without_claiming_equivalence(tmp_path):
    a, b = tmp_path / "a.csv", tmp_path / "b.csv"
    a.write_text("time_s,level\n0,0\n0.1,1\n1,0\n")
    b.write_text("time_s,level\n0,0\n0.2,1\n1,0\n")
    report = tmp_path / "report.json"
    worker = PipelineWorker("simulide_traces", original_csv=a, reconstructed_csv=b,
                            tolerance_s=0.01, report_path=report)
    results, errors = [], []
    worker.result_ready.connect(results.append)
    worker.error.connect(errors.append)
    worker.run()
    assert not errors
    assert results[0]["result"]["report"]["mismatch_count"] == 1
    saved = json.loads(report.read_text())
    assert saved["equivalence_proven"] is False
    assert saved["compared_at"].endswith("+00:00")
