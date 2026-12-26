"""Фоновый поток MainWindow для долгих операций."""
from __future__ import annotations

from pathlib import Path
import threading

from PySide6.QtCore import QThread, Signal

from core.ai.firmware_agent import FirmwareAgent
from core.analysis.analysis_db import AnalysisDB
from core.analysis.ir_exact_emitter import verify_exact
from core.analysis.pin_usage import build_pin_block
from core.analysis.static_analyzer import StaticAnalysisPipeline
from core.backends.rizin_backend import RizinBackend
from core.hardware_manager import HardwareManager


class PipelineWorker(QThread):
    progress = Signal(str)
    result_ready = Signal(dict)
    error = Signal(str)

    def __init__(self, action_name: str, progress_msg: str = "", **kwargs):
        super().__init__()
        self.action_name = action_name
        self.progress_msg = progress_msg
        self.kwargs = kwargs
        self.cancel_event = threading.Event()

    def request_cancel(self) -> None:
        self.cancel_event.set()
        self.requestInterruption()

    def run(self):
        try:
            if self.progress_msg:
                self.progress.emit(self.progress_msg)

            if self.action_name == "disasm_verify":
                backend = self.kwargs["backend"]
                res = backend.round_trip_verify(
                    self.kwargs["orig_hex"],
                    self.kwargs["asm_out"],
                    self.kwargs["reasm_hex"],
                    self.kwargs.get("mcu_type", "atmega328p"),
                )
                self.result_ready.emit({
                    "type": "disasm_verify",
                    "backend_name": getattr(backend, "display_name", "backend"),
                    "result": res,
                })

            elif self.action_name == "reasm_verify":
                backend = self.kwargs["backend"]
                res = backend.verify_asm_file(
                    self.kwargs["orig_hex"],
                    self.kwargs["asm_file"],
                    self.kwargs["reasm_hex"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    segments=self.kwargs.get("segments"),
                )
                self.result_ready.emit({"type": "reasm_verify", "result": res})

            elif self.action_name == "ai_reconstruct":
                orchestrator = self.kwargs["orchestrator"]
                res = orchestrator.full_ai_pipeline(
                    self.kwargs["disasm_meta"],
                    self.kwargs.get("mcu_type", "atmega328p"),
                )
                self.result_ready.emit({"type": "ai_reconstruct", "result": res})

            elif self.action_name == "agent_run":
                agent: FirmwareAgent = self.kwargs["agent"]
                working_db: AnalysisDB = self.kwargs["working_db"]
                run_res = agent.run(
                    self.kwargs["goal"],
                    db=working_db,
                    raw_asm=self.kwargs.get("raw_asm", ""),
                    cpp_code=self.kwargs.get("cpp_code", ""),
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    read_only=bool(self.kwargs.get("read_only", False)),
                    inspector=self.kwargs.get("inspector"),
                    conversation_history=self.kwargs.get("conversation_history"),
                    cancel_check=lambda: self.cancel_event.is_set() or self.isInterruptionRequested(),
                    on_event=self.progress.emit,
                )
                self.result_ready.emit({
                    "type": "agent_run",
                    "result": {
                        "run": run_res,
                        "db_dict": working_db.to_dict(),
                        "goal": self.kwargs["goal"],
                        "review": bool(self.kwargs.get("review", False)),
                    },
                })

            elif self.action_name == "static_analyze":
                working_db: AnalysisDB = self.kwargs["working_db"]
                pipeline = StaticAnalysisPipeline()
                report = pipeline.run(
                    self.kwargs["raw_asm"],
                    working_db,
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    board_id=self.kwargs.get("board_id"),
                    f_cpu=self.kwargs.get("f_cpu"),
                    toolchain_bin_dir=self.kwargs.get("toolchain_bin_dir"),
                    inspector=self.kwargs.get("inspector"),
                    device_desc=self.kwargs.get("device_desc"),
                    signature_db=self.kwargs.get("signature_db"),
                    clear_previous_auto=True,
                    cancel_check=lambda: self.cancel_event.is_set() or self.isInterruptionRequested(),
                    progress_cb=self.progress.emit,
                )
                self.result_ready.emit({
                    "type": "static_analyze",
                    "result": {
                        "report": report,
                        "db_dict": working_db.to_dict(),
                    },
                })

            elif self.action_name == "cpp_exact":
                result = verify_exact(
                    self.kwargs["program"], self.kwargs["raw_asm"], self.kwargs["result"], self.kwargs["compiler"])
                self.result_ready.emit({"type": "cpp_exact", "result": result, "source": self.kwargs["source"]})

            elif self.action_name == "check_syntax":
                compiler = self.kwargs["compiler"]
                res = compiler.check_syntax(
                    self.kwargs["cpp_code"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    f_cpu=self.kwargs.get("f_cpu"),
                )
                self.result_ready.emit({"type": "check_syntax", "result": res})

            elif self.action_name == "rizin_decompile":
                rz = RizinBackend(custom_rizin_path=self.kwargs.get("custom_rizin_path"))
                res = rz.decompile_function(
                    self.kwargs["firmware_path"],
                    int(self.kwargs["address"]),
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                )
                self.result_ready.emit({"type": "rizin_decompile", "result": res})

            elif self.action_name == "rizin_import":
                rz = RizinBackend(custom_rizin_path=self.kwargs.get("custom_rizin_path"))
                res = rz.analyze_firmware(
                    self.kwargs["firmware_path"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    include_vars=True,
                    include_xrefs=True,
                    include_decompile=bool(self.kwargs.get("include_decompile", False)),
                )
                self.result_ready.emit({
                    "type": "rizin_import",
                    "result": res,
                    "include_decompile": bool(self.kwargs.get("include_decompile", False)),
                })

            elif self.action_name == "compile_cpp":
                compiler = self.kwargs["compiler"]
                res = compiler.compile_cpp(
                    self.kwargs["cpp_code"],
                    self.kwargs["output_hex"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    f_cpu=self.kwargs.get("f_cpu"),
                )
                self.result_ready.emit({"type": "compile_cpp", "result": res})

            elif self.action_name == "simulide_inventory":
                import json
                from core.emulator.simulide_inspector import inspect_circuit

                report = inspect_circuit(self.kwargs["circuit"])
                target = self.kwargs.get("report_path")
                if target:
                    target = Path(target)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                self.result_ready.emit({"type": "simulide_inventory",
                                        "result": {"inventory": report, "report_path": str(target) if target else ""}})

            elif self.action_name in ("simulide_run", "simulide_compare"):
                import hashlib
                import json
                import uuid
                from datetime import datetime, timezone
                from core.emulator.simulide_controller import prepare_circuit, launch_circuit
                source_circuit = Path(self.kwargs["circuit"])
                template_sha256 = hashlib.sha256(source_circuit.read_bytes()).hexdigest()
                output_dir = Path(self.kwargs["output_dir"]) / uuid.uuid4().hex[:12]
                if self.action_name == "simulide_run":
                    firmware = [("selected", self.kwargs["firmware_path"])]
                else:
                    firmware = [("original", self.kwargs["original_hex"])]
                    if self.kwargs.get("reasm_hex"):
                        firmware.append(("reasm", self.kwargs["reasm_hex"]))
                    firmware.append(("reconstructed", self.kwargs["reconstructed_hex"]))
                suffix = Path(self.kwargs["circuit"]).suffix.lower()
                runs = [prepare_circuit(self.kwargs["circuit"], self.kwargs["circ_id"], path,
                                        self.kwargs["mcu_type"], output_dir / f"{label}{suffix}")
                        for label, path in firmware]
                if hashlib.sha256(source_circuit.read_bytes()).hexdigest() != template_sha256:
                    raise RuntimeError("Схема изменилась во время подготовки; повторите операцию.")
                from core.emulator.simulide_controller import frequency_hz
                from core.emulator.simulide_inspector import inspect_circuit
                inventory = inspect_circuit(source_circuit)
                selected_mcu = next((m for m in inventory["mcus"] if m["CircId"] == self.kwargs["circ_id"]), {})
                actual_hz = frequency_hz(runs[0]["frequency"])
                expected_hz = int(self.kwargs.get("f_cpu") or 0)
                clock_warning = (f"Частота схемы {runs[0]['frequency']} не совпадает с "
                                 f"частотой проекта {expected_hz} Hz. Проверьте тайминги."
                                 if actual_hz and expected_hz and actual_hz != expected_hz else "")
                flash_equal = {}
                if self.action_name == "simulide_compare":
                    flash_equal["original_vs_reconstructed"] = (runs[0]["flash_sha256"] == runs[-1]["flash_sha256"])
                    if len(runs) == 3:
                        flash_equal["original_vs_reasm"] = (runs[0]["flash_sha256"] == runs[1]["flash_sha256"])
                manifest = {"format": "simulide-preparation-v1", "prepared_at": datetime.now(timezone.utc).isoformat(),
                            "template_circuit": str(source_circuit.resolve()),
                            "template_sha256": template_sha256,
                            "mcu": self.kwargs["mcu_type"], "f_cpu": expected_hz,
                            "clock_warning": clock_warning, "runs": runs,
                            "circuit_configuration": inventory["circuit"],
                            "component_counts": inventory["component_counts"],
                            "selected_mcu": selected_mcu,
                            "connected_mcu_pins": [p["pin"] for p in inventory["mcu_pins"].get(self.kwargs["circ_id"], [])],
                            "observation_hints": [hint for hint in inventory["observation_hints"]
                                                  if hint["mcu"] == self.kwargs["circ_id"]],
                            "flash_equal": flash_equal, "simulation_observed": False,
                            "equivalence_proven": False}
                manifest_path = output_dir / "manifest.json"
                manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                if self.action_name == "simulide_run":
                    launch_circuit(self.kwargs["executable"], runs[0]["circuit"])
                self.result_ready.emit({"type": self.action_name,
                                        "result": {"runs": runs, "clock_warning": clock_warning,
                                                   "manifest": str(manifest_path),
                                                   "flash_equal": manifest["flash_equal"]}})

            elif self.action_name == "simulide_auto_verify":
                from core.emulator.simulide_automation import SimulIDEAutomation
                res = SimulIDEAutomation(self.kwargs["runner"]).verify(
                    self.kwargs["circuit"], self.kwargs["circ_id"], self.kwargs["mcu_type"],
                    self.kwargs["original_hex"], self.kwargs["reconstructed_hex"],
                    self.kwargs["scenario"], self.kwargs["output_dir"])
                self.result_ready.emit({"type": "simulide_auto_verify", "result": res})

            elif self.action_name == "simulide_auto_verify_terminal":
                import uuid
                from tools.verify_terminal_draft import verify_terminal_draft
                res = verify_terminal_draft(
                    runner=self.kwargs["runner"], circuit=self.kwargs["circuit"],
                    circ_id=self.kwargs["circ_id"], mcu=self.kwargs["mcu_type"],
                    original=self.kwargs["original_hex"], candidate=self.kwargs["reconstructed_hex"],
                    base=self.kwargs["scenario"], commands=self.kwargs["commands"],
                    marker=self.kwargs["marker"],
                    output=Path(self.kwargs["output_dir"]) / ('terminal-' + uuid.uuid4().hex[:12]))
                res["terminal_draft"] = True
                self.result_ready.emit({"type": "simulide_auto_verify", "result": res})

            elif self.action_name == "simulide_vcd_compare":
                import json
                import os
                import tempfile
                from datetime import datetime, timezone
                from core.emulator.simulide_vcd import compare_vcd

                report = compare_vcd(self.kwargs["original_vcd"], self.kwargs["reconstructed_vcd"],
                                     tolerance_s=self.kwargs["tolerance_s"])
                target = Path(self.kwargs["report_path"])
                target.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp = tempfile.mkstemp(prefix=".vcd-", suffix=".json", dir=target.parent)
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as stream:
                        json.dump({"compared_at": datetime.now(timezone.utc).isoformat(), **report},
                                  stream, ensure_ascii=False, indent=2)
                        stream.write("\n")
                    os.replace(tmp, target)
                finally:
                    Path(tmp).unlink(missing_ok=True)
                self.result_ready.emit({"type": "simulide_vcd_compare",
                                        "result": {"report": report, "path": str(target)}})

            elif self.action_name == "simulide_traces":
                import json
                import os
                import tempfile
                from datetime import datetime, timezone
                from core.emulator.simulide_trace import compare_digital_traces

                report = compare_digital_traces(
                    self.kwargs["original_csv"], self.kwargs["reconstructed_csv"],
                    self.kwargs["tolerance_s"])
                target = Path(self.kwargs["report_path"])
                target.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp = tempfile.mkstemp(prefix=".trace-", suffix=".json", dir=target.parent)
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as stream:
                        json.dump({"compared_at": datetime.now(timezone.utc).isoformat(), **report},
                                  stream, ensure_ascii=False, indent=2)
                        stream.write("\n")
                    os.replace(tmp, target)
                finally:
                    Path(tmp).unlink(missing_ok=True)
                self.result_ready.emit({"type": "simulide_traces",
                                        "result": {"report": report, "path": str(target)}})

            elif self.action_name == "verify_io":
                verifier = self.kwargs["verifier"]
                res = verifier.verify_io_equivalence(
                    self.kwargs["orig_hex"],
                    self.kwargs["rec_hex"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    f_cpu=self.kwargs.get("f_cpu"),
                )
                self.result_ready.emit({"type": "verify_io", "result": res})

            elif self.action_name == "pin_usage":
                self._run_pin_usage()

            elif self.action_name == "dump_mcu":
                hw: HardwareManager = self.kwargs["hardware"]
                port = self.kwargs["port"]
                mcu_type = self.kwargs["mcu_type"]
                programmer = self.kwargs["programmer"]
                baudrate = int(self.kwargs["baudrate"])
                check_sec = bool(self.kwargs.get("check_security", False))
                dump_eeprom_flag = bool(self.kwargs.get("dump_eeprom", False))
                touch_1200 = bool(self.kwargs.get("touch_1200_bps", False))
                tmp_out = Path(self.kwargs["temp_output"])
                tmp_eeprom = Path(self.kwargs["temp_eeprom"]) if self.kwargs.get("temp_eeprom") else None

                resolved_port = None
                touch_warnings: list[str] = []
                if touch_1200:
                    self.progress.emit(f"1200-bps сброс платы на {port}...")
                    t_res = hw.trigger_1200bps_touch(port)
                    if not t_res.get("success"):
                        self.result_ready.emit({
                            "type": "dump_mcu",
                            "result": {
                                "dump": {"success": False, "error": t_res.get("error", "Ошибка 1200-bps touch.")},
                                "security": None,
                                "eeprom": None,
                                "temp_output": str(tmp_out),
                                "temp_eeprom": str(tmp_eeprom) if tmp_eeprom else "",
                                "mcu_type": mcu_type,
                            },
                        })
                        return
                    resolved_port = str(t_res["port"])
                    if t_res.get("warning"):
                        touch_warnings.append(str(t_res["warning"]))

                security_res = None
                if check_sec:
                    security_res = hw.read_mcu_security_and_fuses(
                        port=port,
                        mcu_type=mcu_type,
                        programmer=programmer,
                        baudrate=baudrate,
                        include_fuses=True,
                        resolved_port=resolved_port,
                    )

                dump_res = hw.dump_flash(
                    port=port,
                    output_path=tmp_out,
                    mcu_type=mcu_type,
                    programmer=programmer,
                    baudrate=baudrate,
                    resolved_port=resolved_port,
                )

                eeprom_res = None
                if dump_res.get("success") and dump_eeprom_flag and tmp_eeprom is not None:
                    self.progress.emit("Чтение EEPROM через avrdude...")
                    eeprom_res = hw.dump_eeprom(
                        port=port,
                        output_path=tmp_eeprom,
                        mcu_type=mcu_type,
                        programmer=programmer,
                        baudrate=baudrate,
                        resolved_port=resolved_port,
                    )

                self.result_ready.emit({
                    "type": "dump_mcu",
                    "result": {
                        "dump": dump_res,
                        "security": security_res,
                        "eeprom": eeprom_res,
                        "touch_warnings": touch_warnings,
                        "temp_output": str(tmp_out),
                        "temp_eeprom": str(tmp_eeprom) if tmp_eeprom else "",
                        "mcu_type": mcu_type,
                        "board_id": self.kwargs.get("board_id"),
                        "f_cpu": self.kwargs.get("f_cpu"),
                    },
                })

            elif self.action_name == "flash_mcu":
                hw = self.kwargs["hardware"]
                res = hw.flash_firmware(
                    port=self.kwargs["port"],
                    firmware_path=self.kwargs["firmware_path"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    programmer=self.kwargs.get("programmer", "arduino"),
                    baudrate=int(self.kwargs.get("baudrate", 115200)),
                    verify=bool(self.kwargs.get("verify", True)),
                    disable_auto_erase=self.kwargs.get("disable_auto_erase"),
                    bootloader_size=self.kwargs.get("bootloader_size"),
                    allow_bootloader_overwrite=bool(self.kwargs.get("allow_bootloader_overwrite", False)),
                    touch_1200_bps=bool(self.kwargs.get("touch_1200_bps", False)),
                )
                self.result_ready.emit({
                    "type": "flash_mcu",
                    "result": {
                        "flash": res,
                        "mcu_type": self.kwargs.get("mcu_type", "atmega328p"),
                        "firmware_name": Path(self.kwargs["firmware_path"]).name,
                    },
                })

        except Exception as e:
            self.error.emit(str(e))

    def _run_pin_usage(self) -> None:
        try:
            block, report = build_pin_block(
                self.kwargs["raw_asm"],
                mcu_type=self.kwargs["mcu_type"],
                f_cpu=self.kwargs["f_cpu"],
                board_id=self.kwargs.get("board_id", ""),
                function_names=self.kwargs.get("function_names"),
                should_stop=self.cancel_event.is_set,
            )
            result = {
                "block": block,
                "outputs": sum(pin.group != "input" for pin in report.pins),
                "inputs": sum(pin.group != "output" for pin in report.pins),
                "unresolved": len(report.unresolved),
                "supported": report.supported,
            }
        except Exception as exc:  # список пинов вспомогательный: без модального окна
            result = {"error": str(exc)}
        if not self.cancel_event.is_set():
            self.result_ready.emit({
                "type": "pin_usage",
                "result": result,
                "note": self.kwargs.get("note", ""),
                "save": self.kwargs.get("save", False),
            })
