"""Versioned runner contract for *modified* SimulIDE builds, not stock SR2.

A runner must implement `--mcu-ide-capabilities` and `--mcu-ide-run`, accept a
single JSON request on stdin and return a JSON object on stdout. Never treat a
process exit or a file's presence alone as observed I/O. Each firmware uses a
fresh process and a copy of the same source circuit.
"""
from __future__ import annotations

import hashlib
import json
import math
import subprocess
import uuid
from pathlib import Path
from typing import Any

from core.emulator.simulide_controller import SimulIDEError, prepare_circuit
from core.emulator.simulide_inspector import inspect_circuit
from core.emulator.simulide_vcd import compare_vcd

PROTOCOL = "mcu-ide-simulide-runner-v1"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_scenario(scenario: dict, inventory: dict, circ_id: str) -> dict:
    """Use explicit circuit endpoint IDs; never infer stimuli from a HEX."""
    if not isinstance(scenario, dict):
        raise SimulIDEError("Сценарий должен быть JSON-объектом.")
    # A silently ignored UART/G-code field could produce a false PASS for a
    # firmware whose command parser was never exercised. Reject extensions
    # until both the runner and the comparison report attest to their use.
    unsupported = set(scenario) - {"duration_s", "tolerance_s", "inputs", "channels"}
    if unsupported:
        raise SimulIDEError("Сценарий содержит неподдерживаемые поля: "
                            + ", ".join(sorted(map(str, unsupported)))
                            + ". UART/строки пока не подаются в симулятор.")
    try:
        duration = float(scenario["duration_s"])
        tolerance = float(scenario.get("tolerance_s", 0.01))
    except (KeyError, TypeError, ValueError) as exc:
        raise SimulIDEError("Укажите duration_s и tolerance_s в секундах.") from exc
    if not 0 < duration <= 300 or not math.isfinite(duration):
        raise SimulIDEError("duration_s должен быть в диапазоне (0, 300] секунд.")
    if not 0 <= tolerance <= 60 or not math.isfinite(tolerance):
        raise SimulIDEError("tolerance_s должен быть в диапазоне [0, 60] секунд.")
    pins = {pin for net in inventory["nets"] for pin in net["pins"]}
    raw_inputs = scenario.get("inputs", [])
    channels = scenario.get("channels", {})
    if not isinstance(raw_inputs, list) or len(raw_inputs) > 1000:
        raise SimulIDEError("inputs должен быть списком до 1000 событий.")
    if not isinstance(channels, dict) or not 1 <= len(channels) <= 128:
        raise SimulIDEError("channels: укажите 1..128 цифровых VCD-каналов (оригинал → реконструкция).")
    if any(not isinstance(k, str) or not isinstance(v, str) or not k or not v for k, v in channels.items()):
        raise SimulIDEError("Имена каналов VCD должны быть непустыми строками.")
    if len(set(channels.values())) != len(channels):
        raise SimulIDEError("Один канал реконструкции не может соответствовать двум каналам оригинала.")
    inputs = []
    for item in raw_inputs:
        if not isinstance(item, dict) or item.get("pinid") not in pins:
            raise SimulIDEError("Вход pinid должен буквально присутствовать в соединениях схемы.")
        if not isinstance(item.get("value"), int) or isinstance(item["value"], bool) or item["value"] not in (0, 1):
            raise SimulIDEError("Значение цифрового входа может быть только 0 или 1.")
        try:
            time_s = float(item["time_s"])
        except (KeyError, TypeError, ValueError) as exc:
            raise SimulIDEError("У входа требуется time_s.") from exc
        if not math.isfinite(time_s) or not 0 <= time_s < duration or (inputs and time_s < inputs[-1]["time_s"]):
            raise SimulIDEError("События входов должны идти по времени 0..duration_s.")
        inputs.append({"time_s": time_s, "pinid": item["pinid"], "value": item["value"]})
    if circ_id not in {m["CircId"] for m in inventory["mcus"]}:
        raise SimulIDEError("Выбранный MCU отсутствует в схеме.")
    return {"duration_s": duration, "tolerance_s": tolerance, "inputs": inputs, "channels": channels}


class SimulIDEAutomation:
    def __init__(self, runner: str | Path, *, timeout_s: float = 120):
        self.runner = Path(runner).expanduser().resolve()
        if not self.runner.is_file():
            raise SimulIDEError("Укажите отдельный исполняемый файл управляемой сборки SimulIDE.")
        if not 1 <= timeout_s <= 600:
            raise SimulIDEError("Недопустимый таймаут runner.")
        self.timeout_s = timeout_s

    def _request(self, flag: str, payload: dict | None = None) -> dict:
        try:
            proc = subprocess.run(
                [str(self.runner), flag], input=(json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8") if payload else b"",
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=str(self.runner.parent),
                timeout=min(self.timeout_s, 5) if flag == "--mcu-ide-capabilities" else self.timeout_s,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SimulIDEError(f"Управляемая SimulIDE не ответила: {exc}") from exc
        if len(proc.stdout) > 4_000_000:
            raise SimulIDEError("Runner вернул слишком большой ответ.")
        try:
            response = json.loads(proc.stdout)
        except (ValueError, UnicodeError) as exc:
            if proc.returncode:
                raise SimulIDEError(f"Runner завершился с кодом {proc.returncode}: "
                                     + proc.stderr.decode("utf-8", errors="replace")[:400]) from exc
            raise SimulIDEError("Runner не вернул корректный JSON-ответ.") from exc
        if not isinstance(response, dict) or response.get("protocol") != PROTOCOL:
            raise SimulIDEError("Этот исполняемый файл не поддерживает протокол автоматизации IDE.")
        if response.get("error"):
            raise SimulIDEError(f"Runner: {response['error']}")
        if proc.returncode:
            raise SimulIDEError(f"Runner завершился с кодом {proc.returncode} без объяснения ошибки.")
        return response

    def capabilities(self) -> dict:
        result = self._request("--mcu-ide-capabilities")
        if not all(result.get(key) is True for key in ("fresh_instance", "simulated_time", "digital_inputs", "vcd_capture")):
            raise SimulIDEError("Runner не поддерживает изолированные запуски, входы, время или VCD-захват.")
        return result

    def verify(self, circuit: str | Path, circ_id: str, mcu: str,
               original: str | Path, reconstructed: str | Path,
               scenario: dict, output_dir: str | Path) -> dict:
        caps = self.capabilities()  # fail before preparing circuits or claiming results
        if mcu.lower() not in [str(x).lower() for x in caps.get("mcus", [])]:
            raise SimulIDEError(f"Runner не заявил поддержку MCU {mcu}.")
        source = Path(circuit).resolve()
        inventory = inspect_circuit(source)
        plan = validate_scenario(scenario, inventory, circ_id)
        template_hash = _sha256(source)
        root = Path(output_dir) / uuid.uuid4().hex[:12]
        suffix = source.suffix.lower()
        runs = []
        for label, firmware in (("original", original), ("reconstructed", reconstructed)):
            if _sha256(source) != template_hash:
                raise SimulIDEError("Исходная схема изменилась между запусками.")
            run_dir = root / label
            run_dir.mkdir(parents=True, exist_ok=True)
            prepared = prepare_circuit(source, circ_id, firmware, mcu, run_dir / ("circuit" + suffix))
            request = {"protocol": PROTOCOL, "circuit": prepared["circuit"],
                       "circuit_sha256": _sha256(Path(prepared["circuit"])),
                       "firmware": prepared["firmware"], "firmware_sha256": prepared["firmware_sha256"],
                       "mcu": mcu, "circ_id": circ_id, "scenario": plan,
                       "output_vcd": str((run_dir / "capture.vcd").resolve())}
            reply = self._request("--mcu-ide-run", request)
            # Attestation is a runner contract, not proof against a malicious binary.
            for key in ("circuit_sha256", "firmware_sha256", "mcu", "circ_id"):
                if reply.get(key) != request[key]:
                    raise SimulIDEError(f"Runner не подтвердил {key}; результат неопределён.")
            if reply.get("applied_inputs") != plan["inputs"] or reply.get("simulation_time_s") != plan["duration_s"]:
                raise SimulIDEError("Runner не подтвердил входы или длительность симуляции.")
            capture = Path(request["output_vcd"])
            if (reply.get("vcd_path") != str(capture) or not capture.is_file() or
                    capture.stat().st_size > 8 * 1024 * 1024 or reply.get("vcd_sha256") != _sha256(capture)):
                raise SimulIDEError("Runner не записал подтверждённый VCD в каталог текущего запуска.")
            runs.append({"label": label, "prepared": prepared, "request": request, "response": reply})
        result = compare_vcd(runs[0]["request"]["output_vcd"], runs[1]["request"]["output_vcd"],
                             tolerance_s=plan["tolerance_s"], signal_map=plan["channels"])
        for capture in (result["original"], result["reconstructed"]):
            for signal in capture["signals"].values():
                # Edge alignment tolerance must never excuse a truncated capture.
                clock_error = max(1e-9, plan["duration_s"] * 1e-6)
                if abs(signal["duration_s"] - plan["duration_s"]) > clock_error:
                    raise SimulIDEError("VCD не охватывает заявленное время симуляции; тест не подтверждён.")
        result.update({"runner_protocol": PROTOCOL, "scenario": plan, "runs": runs,
                       "circuit_source_sha256": template_hash, "equivalence_proven": False,
                       "scope_note": "Runner attested to isolated runs, input events and simulated time; "
                                     "this relies on the runner's correctness, not independent proof. "
                                     "Only selected connected digital channels were compared; unobserved "
                                     "behaviour and firmware equivalence remain unverified."})
        root.mkdir(parents=True, exist_ok=True)
        target = root / "report.json"
        target.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return {"report": result, "report_path": str(target)}
