"""Compact, fail-closed provenance and measurements for generic two-HEX runs.

No count of matching UART bytes is a firmware equivalence claim. Missing
attestation is NOT_VERIFIED, never zero. Keep full traces in their reports.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path


class BaselineError(ValueError):
    pass


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def summarize_run(*, runner: Path, circuit: Path, original: Path, candidate: Path,
                  scenario: Path, manifest: Path) -> dict:
    known = json.loads(manifest.read_text(encoding="utf-8"))
    if known.get("status") not in ("mismatch", "observations_match") or not known.get("report_path"):
        raise BaselineError(f"Two-HEX run not verified: {known.get('error', known.get('status'))}")
    report = json.loads(Path(known["report_path"]).read_text(encoding="utf-8"))
    plan = json.loads(scenario.read_text(encoding="utf-8"))
    runner_hash, circuit_hash = digest(runner), digest(circuit)
    original_hash, candidate_hash = digest(original), digest(candidate)
    if (original_hash == candidate_hash or known.get("original_sha256") != original_hash or
            known.get("candidate_sha256") != candidate_hash or
            report.get("runner_binary_sha256") != runner_hash or
            report.get("circuit_source_sha256") != circuit_hash or
            report.get("equivalence_proven") is not False or
            known.get("equivalence_proven") is not False or
            not isinstance(report.get("runner_capabilities"), dict) or
            report.get("runner_protocol") != report["runner_capabilities"].get("protocol") or
            report.get("mismatch_count") != known.get("mismatch_count") or
            type(report.get("mismatch_count")) is not int or
            len(report.get("mismatches", [])) != report["mismatch_count"]):
        raise BaselineError("Attested runner, inputs, mismatch count or comparison identity differs")
    measured = report.get("scenario", {})
    for key in ("duration_s", "tolerance_s", "channels", "inputs"):
        if measured.get(key) != plan.get(key):
            raise BaselineError(f"Scenario {key} differs from measured run")
    if "serial" in plan:
        for key in ("terminal_id", "baudrate", "inputs", "capture_from_s"):
            if measured.get("serial", {}).get(key) != plan["serial"].get(key):
                raise BaselineError(f"Serial scenario {key} differs from measured run")
    if not isinstance(report.get("runs"), list) or len(report["runs"]) != 2:
        raise BaselineError("Two attested isolated firmware runs required")
    for side, run, expected_hash in zip(("original", "reconstructed"), report["runs"],
                                        (original_hash, candidate_hash)):
        request, reply = run["request"], run["response"]
        if (request.get("firmware_sha256") != expected_hash or
                reply.get("firmware_sha256") != expected_hash or
                request.get("scenario") != measured or
                request.get("circuit_sha256") != reply.get("circuit_sha256") or
                digest(Path(request["circuit"])) != request["circuit_sha256"] or
                digest(Path(request["firmware"])) != expected_hash or
                digest(Path(request["output_vcd"])) != reply.get("vcd_sha256") or
                report[side]["sha256"] != reply.get("vcd_sha256") or
                reply.get("serial_tx_hex") != report.get(f"serial_{side}_hex") or
                any(reply.get(trace) != report.get(f"{trace[:-6]}_{side}") for trace in (
                    "uart_rx_trace", "uart_rx_irq_trace", "uart_rx_enable_trace", "uart_tx_write_trace")) or
                (report['runner_capabilities'].get('indirect_data_pre_rxen_trace') is True and
                 (not isinstance(reply.get('indirect_data_pre_rxen_trace'), dict) or
                  reply['indirect_data_pre_rxen_trace'] != report.get(f'indirect_data_{side}')))):
            raise BaselineError("Run firmware, UART, prepared circuit or VCD attestation differs")
    by_side = {}
    for side in ("original", "reconstructed"):
        rx = report[f"uart_rx_{side}"]
        delivery = report[f"uart_rx_delivery_{side}"]
        rxen = report[f"uart_rx_enable_{side}"]
        tx = report[f"uart_tx_write_{side}"]
        irq = report[f"uart_rx_irq_{side}"]
        times = report.get(f"serial_{side}_time_ps")
        if (rx["truncated"] or delivery["complete"] is None or
                rxen["truncated"] or irq["truncated"] or tx["truncated"] or
                not isinstance(times, list) or
                len(times) != len(bytes.fromhex(report[f"serial_{side}_hex"]))):
            raise BaselineError(f"UART history truncated or timestamp missing: {side}")
        first_en = next((event for event in rxen["events"]
                         if event["module"].endswith("USART0") and event["enabled"]), None)
        if not first_en or rxen["steps_before_first_usart0_enable"] is None:
            raise BaselineError(f"First RXEN0 not attested: {side}")
        observed_reads = bytes(e["byte"] for e in rx["events"]
                               if e["module"].endswith("USART0Rx") and e["event"] == "read")
        observed_decoded = bytes(e["byte"] for e in rx["events"]
                                 if e["module"].endswith("USART0Rx") and e["event"] == "decoded")
        expected = b"".join(x["text"].encode("ascii") for x in measured["serial"]["inputs"])
        if (delivery["expected_hex"] != expected.hex() or
                delivery["decoded_hex"] != observed_decoded.hex() or
                delivery["complete"] is not (observed_decoded == expected)):
            raise BaselineError(f"Selected MCU decoder and input schedule differ: {side}")
        by_side[side] = {
            "rxen0_time_ps": first_en["time_ps"],
            "steps_before_rxen0": rxen["steps_before_first_usart0_enable"],
            "input_at_decoder": delivery["complete"],
            "expected_rx_hex": delivery["expected_hex"],
            "decoded_rx_hex": delivery["decoded_hex"],
            "cpu_read_rx_hex": observed_reads.hex(),
            "rx_decoded_count": rx["decoded_count"], "rx_cpu_read_count": rx["read_count"],
            "rx_fifo_overruns": rx["overrun_count"],
            "rx_isr_entries": irq["entry_count"], "rx_isr_exits": irq["exit_count"],
            "tx_write_count": tx["count"],
            "first_tx_write": tx["events"][0] if tx["events"] else None,
            "decoded_tx_count": len(times), "first_decoded_tx_time_ps": times[0] if times else None,
            "decoded_tx_sha256": hashlib.sha256(bytes.fromhex(report[f"serial_{side}_hex"])).hexdigest(),
            "physical_sp_outside_sram_count": report[f"physical_sp_{side}"]["outside_sram_count"],
        }
    channels = measured["channels"]
    vcd_mismatches = [x for x in report["mismatches"] if x.get("signal") in channels]
    if report["serial_matched"] != (report["serial_original_hex"] == report["serial_reconstructed_hex"]):
        raise BaselineError("UART transcript match flag contradicts bytes")
    return {
        "status": known["status"], "equivalence_proven": False,
        "runner_sha256": runner_hash, "runner_capabilities": report["runner_capabilities"],
        "circuit_sha256": circuit_hash, "original_sha256": original_hash,
        "candidate_sha256": candidate_hash, "scenario_sha256": digest(scenario),
        "schedule": {"duration_s": measured["duration_s"], "tolerance_s": measured["tolerance_s"],
                     "channels": channels, "inputs": measured["inputs"],
                     "serial": measured.get("serial")},
        "sides": by_side, "uart_text_matched": report["serial_matched"],
        "mismatch_count": report["mismatch_count"], "vcd_mismatch_count": len(vcd_mismatches),
        "vcd_inconclusive": report["inconclusive"],
        "scope": "Attested selected MCU and VCD channels only; no full firmware equivalence or per-command parser proof",
    }


def write_summary(*, runner: Path, circuit: Path, specs: list[dict], output: Path,
                  provenance: dict | None = None) -> dict:
    result = {"format": "simulide-pair-baseline-v1", "equivalence_proven": False,
              "status": "measured", "provenance": provenance or {}, "runs": {}}
    for spec in specs:
        label = spec["label"]
        try:
            result["runs"][label] = summarize_run(
                runner=runner, circuit=circuit, original=spec["original"],
                candidate=spec["candidate"], scenario=spec["scenario"], manifest=spec["manifest"])
        except (BaselineError, OSError, ValueError, KeyError, TypeError) as exc:
            result["runs"][label] = {"status": "not_verified", "equivalence_proven": False,
                                     "reason": f"{type(exc).__name__}: {exc}"[:500]}
            if spec.get("required", True):
                result["status"] = "not_verified"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return result
