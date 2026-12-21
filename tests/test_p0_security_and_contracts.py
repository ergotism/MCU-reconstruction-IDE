# tests/test_p0_security_and_contracts.py
"""Регрессионные тесты стабилизации (этап 1: P0 + Security)."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from intelhex import IntelHex

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.ai.ai_orchestrator import AIOrchestrator, render_template, resolve_litellm_model
from core.ai.prompts import USER_PROMPT_ANNOTATE_TEMPLATE, USER_PROMPT_CPP_SYNTHESIS_TEMPLATE
from core.backends.avr_backend import AVRBackend
from core.backends.base_backend import BaseBackend
from core.behavioral_verifier import BehavioralVerifier
from core.binary_verifier import BinaryVerifier
from core.config_manager import ConfigManager
from core.cpp_compiler import check_cpp_safety
from core.emulator.emulator_engine import EmulatorEngine, ExecutionResult, StimulusSequence
from core.hardware_manager import HardwareManager
from core.hex_utils import hex_to_flat_bytes, load_intel_hex
from core.project_manager import ProjectManager
from core.terminal.serial_client import SerialClient, SerialConfig
from core.toolchain_finder import ToolchainPaths


def _write_sparse_hex(path: Path, addr_low: int = 0x0, addr_high: int = 0x10000000) -> None:
    ih = IntelHex()
    ih[addr_low] = 0x11
    ih[addr_high] = 0x22
    ih.write_hex_file(str(path))


class TestProjectManagerSecurity(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mcu_pm_"))
        self.ws = self.tmp / "workspace"
        self.pm = ProjectManager(self.ws)

    def tearDown(self):
        for p in self.tmp.rglob("*"):
            try:
                p.chmod(0o777)
            except OSError:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_rejects_path_traversal_and_invalid_names(self):
        bad_names = [
            "",
            "   ",
            ".",
            "..",
            "../escape",
            "a/b",
            "a\\b",
            "/tmp/abs_escape",
            "C:\\Windows\\Temp\\evil",
            "CON",
            "nul.txt",
            "bad:name",
            "trail.",
            "has\x00null",
        ]
        for name in bad_names:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    self.pm.create_project(name)

    def test_rejects_silent_overwrite_and_supports_open_project(self):
        proj = self.pm.create_project("demo", "atmega328p")
        fw = self.tmp / "fw.bin"
        fw.write_bytes(b"\x01\x02\x03\x04")
        saved, sha = self.pm.save_original_firmware(fw)
        self.assertEqual(sha, sha.lower())

        with self.assertRaises(FileExistsError):
            self.pm.create_project("demo")

        # Повторное сохранение оригинала не перезаписывает read-only бэкап
        with self.assertRaises(FileExistsError):
            self.pm.save_original_firmware(fw)

        pm2 = ProjectManager(self.ws)
        meta = pm2.open_project(proj)
        self.assertEqual(meta["sha256"], sha)
        self.assertEqual(pm2.get_original_firmware_path(), saved)

        pm2.update_verification_status(asm_bit_exact=True, io_behavioral=False)
        reloaded = pm2.get_metadata()
        self.assertTrue(reloaded["verification_status"]["asm_bit_exact"])
        self.assertFalse(reloaded["verification_status"]["io_behavioral"])


class TestConfigManagerSecurity(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mcu_cfg_"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_atomic_save_permissions_and_non_dict_recovery(self):
        cfg_file = self.tmp / "sub" / "settings.json"
        cm = ConfigManager(config_path=cfg_file)
        self.assertTrue(cm.update({"theme": "matrix", "local_only": True, "openai_api_key": "secret"}))
        self.assertTrue(cfg_file.is_file())

        if os.name == "posix":
            mode = stat.S_IMODE(cfg_file.stat().st_mode)
            self.assertEqual(mode, 0o600)

        cm2 = ConfigManager(config_path=cfg_file)
        self.assertEqual(cm2.get("theme"), "matrix")
        self.assertTrue(cm2.get("local_only"))

        # Некорректный JSON (список вместо объекта) не ломает загрузку
        cfg_file.write_text("[1, 2, 3]", encoding="utf-8")
        cm3 = ConfigManager(config_path=cfg_file)
        self.assertEqual(cm3.get("theme"), "dark")

        # Устаревшее имя темы one_dark нормализуется в dark
        cfg_file.write_text(json.dumps({"theme": "one_dark"}), encoding="utf-8")
        cm4 = ConfigManager(config_path=cfg_file)
        self.assertEqual(cm4.get("theme"), "dark")


class TestHexAndBinaryVerifier(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mcu_hex_"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_sparse_hex_oom_guard(self):
        sparse = self.tmp / "sparse.hex"
        _write_sparse_hex(sparse, 0x0, 0x20000000)

        with self.assertRaises(ValueError):
            load_intel_hex(sparse, max_span_bytes=1024 * 1024)
        with self.assertRaises(ValueError):
            hex_to_flat_bytes(sparse, max_span_bytes=1024 * 1024)
        with self.assertRaises(ValueError):
            BinaryVerifier.compare_files(sparse, sparse, max_span_bytes=1024 * 1024)

        val = HardwareManager._validate_dump(sparse, max_span_bytes=1024 * 1024)
        self.assertFalse(val["is_valid"])

    def test_compare_hex_formatting_and_hex_vs_bin(self):
        data = bytes(range(32))
        hex_lf = self.tmp / "a.hex"
        hex_crlf = self.tmp / "b.hex"
        raw_bin = self.tmp / "c.bin"

        ih = IntelHex()
        ih.puts(0, data)
        ih.write_hex_file(str(hex_lf))
        hex_crlf.write_bytes(hex_lf.read_text(encoding="ascii").replace("\n", "\r\n").encode("ascii"))
        raw_bin.write_bytes(data)

        r1 = BinaryVerifier.compare_files(hex_lf, hex_crlf)
        self.assertTrue(r1["is_exact_match"])
        self.assertEqual(r1["sha256_original"], r1["sha256_reassembled"])

        r2 = BinaryVerifier.compare_files(hex_lf, raw_bin)
        self.assertTrue(r2["is_exact_match"])
        self.assertEqual(r2["sha256_original"], r2["sha256_reassembled"])

    def test_mismatch_truncation_cap_and_empty_files(self):
        a = self.tmp / "a.bin"
        b = self.tmp / "b.bin"
        a.write_bytes(b"\x00" * 200)
        b.write_bytes(b"\xFF" * 200)
        res = BinaryVerifier.compare_files(a, b, max_mismatches=10)
        self.assertFalse(res["is_exact_match"])
        self.assertEqual(res["mismatched_bytes"], 200)
        self.assertEqual(len(res["mismatches"]), 10)
        self.assertTrue(res["mismatches_truncated"])

        e1 = self.tmp / "e1.bin"
        e2 = self.tmp / "e2.bin"
        e1.write_bytes(b"")
        e2.write_bytes(b"")
        re_empty = BinaryVerifier.compare_files(e1, e2)
        self.assertTrue(re_empty["is_exact_match"])
        self.assertEqual(re_empty["match_percent_bits"], 100.0)


class TestAIOrchestratorSecurityAndContracts(unittest.TestCase):
    def test_prompts_placeholders_and_single_pass_rendering(self):
        self.assertEqual(USER_PROMPT_ANNOTATE_TEMPLATE.count("```"), 2)
        for token in ("__MCU_ARCH__", "__MCU_NAME__", "__FUNCTIONS_SUMMARY__", "__ANALYZED_FUNCTIONS_JSON__"):
            self.assertIn(token, USER_PROMPT_CPP_SYNTHESIS_TEMPLATE)

        rendered = render_template(
            "A=__A__ B=__B__",
            {"__A__": "__B__", "__B__": "SECRET"},
        )
        self.assertEqual(rendered, "A=__B__ B=SECRET")

    def test_api_key_isolation_and_local_only_policy(self):
        env = {"OPENAI_API_KEY": "sk-openai-test"}
        with patch.dict(os.environ, env, clear=True):
            # Ollama не должна подхватывать OPENAI_API_KEY
            orch_ollama = AIOrchestrator(provider="ollama", model_name="codellama", local_only=True)
            self.assertIsNone(orch_ollama.api_key)
            kw = orch_ollama._build_completion_kwargs("sys", "usr")
            self.assertEqual(kw["model"], "ollama/codellama")
            self.assertEqual(kw["api_base"], "http://localhost:11434")
            self.assertNotIn("api_key", kw)

            # DeepSeek не должна подхватывать OPENAI_API_KEY
            orch_ds = AIOrchestrator(provider="deepseek", model_name="deepseek-chat")
            self.assertIsNone(orch_ds.api_key)
            self.assertEqual(resolve_litellm_model("deepseek", "deepseek-chat"), "deepseek/deepseek-chat")

            # local_only блокирует облачный провайдер
            orch_cloud_blocked = AIOrchestrator(provider="openai", model_name="gpt-4o-mini", local_only=True)
            with self.assertRaises(PermissionError):
                orch_cloud_blocked._build_completion_kwargs("sys", "usr")

            # Запрет отправки API-ключа по открытому HTTP на внешний хост
            orch_http = AIOrchestrator(
                provider="openai",
                model_name="gpt-4o-mini",
                api_key="sk-real",
                custom_api_base="http://example.com/v1",
            )
            with self.assertRaises(PermissionError):
                orch_http._build_completion_kwargs("sys", "usr")

            # Claude не получает response_format={"type": "json_object"}
            orch_claude = AIOrchestrator(
                provider="anthropic",
                model_name="claude-3-5-sonnet-latest",
                api_key="ant-key",
            )
            kw_claude = orch_claude._build_completion_kwargs("sys", "usr")
            self.assertNotIn("response_format", kw_claude)
            self.assertEqual(kw_claude["model"], "anthropic/claude-3-5-sonnet-latest")

    def test_extract_missing_function_returns_empty_and_pipeline_propagates_errors(self):
        orch = AIOrchestrator(provider="openai", api_key="mock")
        self.assertEqual(orch.extract_function_asm("reset_handler:\n  cli\n", "sub_9999"), "")

        with patch.object(orch, "_call_llm_json", return_value={"error": "bad json"}):
            res = orch.full_ai_pipeline(
                {"asm_text": "sub_0010:\n  ret\n", "functions": [{"name": "sub_0010", "address_hex": "0x0010"}]},
            )
            self.assertFalse(res["success"])
            self.assertIn("error", res)

    def test_cpp_synthesis_prompt_receives_real_data_and_pydantic_coercion(self):
        orch = AIOrchestrator(provider="openai", api_key="mock")
        captured_prompts = []

        def fake_call(sys_p, usr_p):
            captured_prompts.append(usr_p)
            if len(captured_prompts) == 1:
                return {
                    "suggested_name": "init_ports",
                    "summary": "Initializes GPIO",
                    "annotated_asm": "sub_0010:\n  ret",
                    "vulnerabilities_and_bugs": ["raw string warning"],
                }
            return {
                "c_code": "int main(void) { return 0; }",
                "reconstruction_notes": "ok",
            }

        with patch.object(orch, "_call_llm_json", side_effect=fake_call):
            res = orch.full_ai_pipeline(
                {"asm_text": "sub_0010:\n  ret\n", "functions": [{"name": "sub_0010", "address_hex": "0x0010"}]},
            )
        self.assertTrue(res["success"])
        self.assertIn("init_ports", captured_prompts[1])
        self.assertNotIn("__FUNCTIONS_SUMMARY__", captured_prompts[1])
        self.assertNotIn("__ANALYZED_FUNCTIONS_JSON__", captured_prompts[1])
        bugs = res["annotated_functions"][0]["analysis"]["vulnerabilities_and_bugs"]
        self.assertEqual(bugs[0]["description"], "raw string warning")


class TestAVRBackendAndCompilerSafety(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mcu_avr_"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_inherits_base_backend_and_no_silent_mock(self):
        backend = AVRBackend(toolchain=ToolchainPaths())
        self.assertIsInstance(backend, BaseBackend)
        ok, missing = backend.check_tools()
        self.assertFalse(ok)
        self.assertIn("avr-objdump", missing)

        fw = self.tmp / "fw.bin"
        fw.write_bytes(b"\x00\x00")
        with self.assertRaises(RuntimeError):
            backend.disassemble(fw)

        rt = backend.round_trip_verify(fw, self.tmp / "a.asm", self.tmp / "r.bin")
        self.assertFalse(rt["success"])
        self.assertFalse(rt["is_verified"])

    def test_parser_handles_break_jmp0_elided_zeros_and_oob_target(self):
        backend = AVRBackend(toolchain=ToolchainPaths())
        dump = """
   0:\t0c 94 02 00 \tjmp\t0x4\t; 0x4
   4:\t98 95       \tbreak\t; 0x4
   6:\t0c 94 00 00 \tjmp\t0x0\t; 0x0
   a:\t0c 94 99 00 \tjmp\t0x132\t; 0x132
"""
        parsed = backend.parse_objdump_to_asm(dump, mcu_type="atmega328p")
        asm = parsed["asm_text"]
        # break не превращается в break reset_handler
        self.assertIn("    break  ;", asm)
        # jmp 0x0 ссылается на __vectors_start (0x0), а не на reset_handler (0x4)
        self.assertIn("    jmp __vectors_start", asm)
        # Внедиапазонный адрес 0x132 не превращается в неопределённую метку loc_0132
        self.assertNotIn("loc_0132", asm)
        self.assertIn("jmp 0x132", asm)

        with self.assertRaises(ValueError):
            backend.parse_objdump_to_asm("   0:\t00 00 \tnop\n\t...\n")

    def test_assemble_blocks_incbin(self):
        fake_tool = self.tmp / "tool"
        fake_tool.write_bytes(b"")
        tc = ToolchainPaths(avr_as=fake_tool, avr_objcopy=fake_tool, avr_gcc=fake_tool)
        backend = AVRBackend(toolchain=tc)
        asm_file = self.tmp / "evil.asm"
        asm_file.write_text('.incbin "/etc/passwd"\n', encoding="utf-8")
        res = backend.assemble(asm_file, self.tmp / "out.bin")
        self.assertFalse(res["success"])
        self.assertIn(".incbin", res["error"])

    def test_cpp_safety_guard(self):
        self.assertIsNone(check_cpp_safety("#include <avr/io.h>\n#include <stdint.h>\nint main(){}\n"))
        self.assertIsNotNone(check_cpp_safety('#include "/etc/passwd"\n'))
        self.assertIsNotNone(check_cpp_safety('#include "../secret.h"\n'))
        self.assertIsNotNone(check_cpp_safety('#include "C:\\\\Windows\\\\win.ini"\n'))
        self.assertIsNotNone(check_cpp_safety("#include_next <stdio.h>\n"))
        self.assertIsNotNone(check_cpp_safety('#embed "/etc/passwd"\n'))
        self.assertIsNotNone(check_cpp_safety('#inc\\\nlude "/etc/passwd"\n'))
        self.assertIsNotNone(check_cpp_safety('int main(){\n__asm__(\n".incbin \\"/etc/passwd\\""\n);\n}\n'))


class TestHardwareEmulatorAndSerial(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mcu_hw_"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_hardware_manager_validation(self):
        hw = HardwareManager()
        self.assertFalse(hw.dump_flash("COM3", self.tmp / "o.hex", mcu_type="unknown_mcu")["success"])
        self.assertFalse(hw.dump_flash("-evil", self.tmp / "o.hex")["success"])
        self.assertFalse(hw.dump_flash("COM3", self.tmp / "o.hex", programmer="-x")["success"])
        self.assertFalse(hw.dump_flash("COM3", self.tmp / "bad:name.hex")["success"])

    def test_hardware_timeout_handled(self):
        hw = HardwareManager()
        with patch("core.hardware_manager.subprocess.run", side_effect=subprocess.TimeoutExpired("avrdude", 15)):
            res = hw.read_mcu_security_and_fuses("COM3")
        self.assertFalse(res["success"])
        self.assertIn("Таймаут", res["error"])

    def test_emulator_timeout_without_io_is_not_equivalent(self):
        fake_sim = self.tmp / "simavr"
        fake_sim.write_bytes(b"")
        fw1 = self.tmp / "a.bin"
        fw2 = self.tmp / "b.bin"
        fw1.write_bytes(b"\x01")
        fw2.write_bytes(b"\x02")
        eng = EmulatorEngine(toolchain=ToolchainPaths(simavr=fake_sim))
        ver = BehavioralVerifier(eng)

        with patch(
            "core.emulator.emulator_engine.subprocess.run",
            side_effect=subprocess.TimeoutExpired("simavr", 5.0, output=b"", stderr=b""),
        ):
            rep = ver.verify_io_equivalence(fw1, fw2, test_suite=[StimulusSequence(name="Idle")])
        self.assertFalse(rep["is_io_match"])
        self.assertTrue(rep["inconclusive"])

        # Пустой список стимулов не должен возвращать all_passed=True
        empty_rep = ver.run_full_verification(fw1, fw2, [])
        self.assertFalse(empty_rep["all_passed"])

    def test_equal_empty_simavr_outputs_are_not_equivalent(self):
        ver = BehavioralVerifier(EmulatorEngine(toolchain=ToolchainPaths()))
        empty = ExecutionResult(success=True, engine="simavr", is_mock=False)
        report = ver.compare_executions(empty, empty)
        self.assertFalse(report["equivalent"])
        self.assertTrue(report["inconclusive"])
        self.assertEqual(report["match_percentage"], 0.0)
        self.assertIn("пустых результатов", report["reason"])

    def test_full_io_observation_can_still_pass_contract(self):
        ver = BehavioralVerifier(EmulatorEngine(toolchain=ToolchainPaths()))
        orig = ExecutionResult(
            success=True,
            uart_output=b"OK\\r\\n",
            gpio_trace=[(10, 1, 1)],
            gpio_output_observed=True,
            engine="simavr",
        )
        recon = ExecutionResult(
            success=True,
            uart_output=b"OK\\r\\n",
            gpio_trace=[(10, 1, 1)],
            gpio_output_observed=True,
            engine="simavr",
        )
        report = ver.compare_executions(orig, recon)
        self.assertTrue(report["equivalent"])
        self.assertFalse(report["inconclusive"])
        self.assertTrue(report["coverage_complete"])
        self.assertEqual(report["match_percentage"], 100.0)

    def test_avr_round_trip_verify_contract_mocked(self):
        fake_tool = self.tmp / "avr-tool"
        fake_tool.write_bytes(b"")
        tc = ToolchainPaths(
            avr_objdump=fake_tool,
            avr_as=fake_tool,
            avr_gcc=fake_tool,
            avr_objcopy=fake_tool,
        )
        backend = AVRBackend(toolchain=tc)
        orig_bytes = bytes([0x0C, 0x94, 0x02, 0x00, 0xF8, 0x94, 0xFF, 0xCF])
        orig_bin = self.tmp / "orig.bin"
        orig_bin.write_bytes(orig_bytes)
        asm_out = self.tmp / "out.asm"
        reasm_bin = self.tmp / "reasm.bin"

        seen_cmds = []

        def fake_run(cmd, **kwargs):
            seen_cmds.append(cmd)
            proc = MagicMock()
            proc.returncode = 0
            proc.stderr = ""
            if "-D" in cmd:
                proc.stdout = (
                    "   0:\t0c 94 02 00 \tjmp\t0x4\t; 0x4\n"
                    "   4:\tf8 94       \tcli\n"
                    "   6:\tff cf       \trjmp\t.-2\t; 0x6\n"
                )
            else:
                proc.stdout = ""
                if "-O" in cmd:
                    Path(cmd[-1]).write_bytes(orig_bytes)
            return proc

        with patch("core.backends.avr_backend.subprocess.run", side_effect=fake_run):
            res = backend.round_trip_verify(orig_bin, asm_out, reasm_bin, "atmega328p")

        self.assertTrue(res["success"], msg=res.get("error"))
        self.assertTrue(res["is_verified"])
        self.assertTrue(asm_out.is_file())
        self.assertIn("-z", seen_cmds[0])
        self.assertIn("avr5", seen_cmds[0])

    @patch("core.terminal.serial_client.serial.Serial")
    def test_serial_client_closes_port_on_error_and_returns_bool(self, mock_serial_cls):
        mock_port = MagicMock()
        mock_port.is_open = True
        mock_port.in_waiting = 0
        mock_port.write.side_effect = OSError("write boom")
        mock_serial_cls.return_value = mock_port

        client = SerialClient()
        try:
            ok, _ = client.open_port(SerialConfig(port="COM1"))
            self.assertTrue(ok)
            self.assertIs(client.send_bytes(b"\x01"), False)
            errors = []
            client.error_occurred.connect(errors.append)
            client._handle_worker_error("disconnect boom")
            self.assertFalse(client.is_connected)
            self.assertEqual(errors, ["disconnect boom"])
            mock_port.close.assert_called()
        finally:
            client.close_port()


class TestGUIOffscreen(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from PySide6.QtWidgets import QApplication
        cls.app = QApplication.instance() or QApplication(["test", "-platform", "offscreen"])

    def test_ai_dock_plain_text_and_malformed_bugs(self):
        from gui.widgets.ai_dock import AIDockWidget
        dock = AIDockWidget()
        dock.set_notes("<h1>Injected</h1>")
        self.assertEqual(dock.ai_notes.toPlainText(), "<h1>Injected</h1>")
        self.assertNotIn("<h1", dock.ai_notes.toHtml().lower())

        dock.set_bugs([{"severity": "HIGH", "description": "race"}, "plain item"])
        self.assertEqual(dock.bugs_list.count(), 2)

        dock.set_v2_status(False, 0.0, is_mock=True)
        self.assertIn("NOT VERIFIED", dock.v2_status.text())

    def test_main_window_lifecycle_and_settings_theme_preserved(self):
        from core.config_manager import config
        from gui.main_window import MainWindow
        from gui.widgets.settings_dialog import SettingsDialog

        with tempfile.TemporaryDirectory(prefix="mcu_gui_") as tmp_dir:
            tmp_p = Path(tmp_dir)
            orig_settings = config.settings.copy()
            orig_path = config.config_path
            try:
                config.config_path = tmp_p / "settings.json"
                config.settings["theme"] = "matrix"
                config.settings["local_only"] = True

                win = MainWindow(toolchain=ToolchainPaths(), workspace_dir=tmp_p / "ws")
                dlg = SettingsDialog(win)
                self.assertEqual(dlg.theme_combo.currentData(), "matrix")
                self.assertTrue(dlg.local_only_chk.isChecked())
                dlg.close()

                # Проверяем обработку неудачной AI-реконструкции (не затирает C++)
                win.cpp_editor.setPlainText("// keep me")
                with patch("gui.main_window.QMessageBox.warning"):
                    win._on_worker_finished({
                        "type": "ai_reconstruct",
                        "result": {"success": False, "error": "boom", "annotated_functions": []},
                    })
                self.assertEqual(win.cpp_editor.toPlainText(), "// keep me")

                # Проверяем успешную AI-реконструкцию и сохранение артефактов
                win.current_project_dir = win.pm.create_project("gui_proj")
                win._on_worker_finished({
                    "type": "ai_reconstruct",
                    "result": {
                        "success": True,
                        "annotated_functions": [{
                            "original_name": "sub_0010",
                            "address": "0x0010",
                            "analysis": {
                                "suggested_name": "blink",
                                "summary": "Toggles LED",
                                "variables": [],
                                "vulnerabilities_and_bugs": [],
                            },
                        }],
                        "reconstructed_cpp": {
                            "c_code": "int main(void) { return 0; }",
                            "reconstruction_notes": "Clean",
                        },
                        "annotations_summary": "• sub_0010 (0x0010) -> blink: Toggles LED",
                    },
                })
                self.assertIn("blink", win.ai_dock.ai_notes.toPlainText())
                self.assertTrue((win.current_project_dir / "disasm" / "ai_annotations.json").is_file())
                self.assertTrue((win.current_project_dir / "reconstructed_src" / "reconstructed.cpp").is_file())

                # Проверяем статус mismatch при disasm_verify
                win._on_worker_finished({
                    "type": "disasm_verify",
                    "result": {
                        "success": True,
                        "disassembly": {"asm_text": "nop\n", "functions": []},
                        "verification": {
                            "is_exact_match": False,
                            "match_percent_bits": 75.0,
                            "sha256_original": "abcd" * 16,
                        },
                    },
                })
                self.assertIn("MISMATCH", win.ai_dock.v1_status.text())
                self.assertNotIn("100.00%", win.statusBar().currentMessage())

                # Проверяем, что SerialDockWidget не логирует [TX] при ошибке send_text
                from unittest.mock import PropertyMock
                win.dock_terminal.send_input.setText("HELLO")
                with patch.object(SerialClient, "is_connected", new_callable=PropertyMock, return_value=True), \
                     patch.object(win.dock_terminal.serial_client, "send_text", return_value=False):
                    win.dock_terminal.send_data()
                self.assertNotIn("[TX]", win.dock_terminal.terminal_view.toPlainText())

                win.close()
                self.app.processEvents()
            finally:
                config.settings = orig_settings
                config.config_path = orig_path


if __name__ == "__main__":
    unittest.main(verbosity=2)
