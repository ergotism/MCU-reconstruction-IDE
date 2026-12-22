from __future__ import annotations

import socket
import sys
import threading
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.emulator.picsimlab_controller import PICSimLabController, PICSimLabError


def fake_server(responses: list[str]):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    port = server.getsockname()[1]
    received: list[str] = []

    def serve():
        for response in responses:
            conn, _ = server.accept()
            with conn:
                data = conn.recv(4096)
                received.append(data.decode("utf-8").strip())
                conn.sendall((response + "\r\nOk\r\n>").encode("utf-8"))
        server.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port, received, thread


def test_remote_control_load_reset_and_start_sequence():
    hex_file = Path.cwd() / "folder with spaces" / "firmware build.hex"
    hex_file.parent.mkdir(exist_ok=True)
    hex_file.write_text(":00000001FF\n", encoding="ascii")
    port, received, thread = fake_server([
        "Board: Arduino Uno\nProcessor: atmega328p\nFrequency: 16000000 Hz",
        "Loaded",
        "Reset",
        "Simulation started",
    ])
    controller = PICSimLabController(port=port, timeout=1)
    result = controller.launch_and_run("", hex_file, "atmega328p")
    thread.join(timeout=2)
    assert result["mcu"] == "atmega328p"
    assert received[0] == "info"
    assert received[1] == f"loadhex {hex_file.resolve().as_posix()}"
    assert received[2:] == ["reset", "sim start"]
    hex_file.unlink()
    hex_file.parent.rmdir()


def test_controller_refuses_wrong_mcu_before_loading(tmp_path: Path):
    hex_file = tmp_path / "fw.hex"
    hex_file.write_text(":00000001FF\n", encoding="ascii")
    port, received, thread = fake_server(["Board: other\nProcessor: atmega2560"])
    controller = PICSimLabController(port=port, timeout=1)
    with pytest.raises(PICSimLabError, match="выбрана модель atmega2560"):
        controller.launch_and_run("", hex_file, "atmega328p")
    thread.join(timeout=2)
    assert received == ["info"]


def test_controller_surfaces_remote_command_error():
    port, _, thread = fake_server(["ERROR"])
    with pytest.raises(PICSimLabError, match="отклонил команду"):
        PICSimLabController(port=port, timeout=1).get_info()
    thread.join(timeout=2)


def test_io_inventory_returns_pic_sim_lab_reported_objects_and_pin_directions():
    port, received, thread = fake_server([
        "Board: Arduino Uno\nProcessor: atmega328p\npart[02].in[01] BUTTON=1",
        'pin[19] D O 0 000 0.000 "PB5/D13"',
    ])
    inventory = PICSimLabController(port=port, timeout=1).get_io_inventory()
    thread.join(timeout=2)
    assert received == ["info", "pinsl"]
    assert "part[02].in[01]" in inventory["objects"]
    assert 'pin[19] D O' in inventory["pins"]


def test_get_value_parses_prompt_prefixed_picsimlab_output_with_banner():
    response = (
        "PICSimLab Remote Control Interface\n"
        "Type help to see supported commands\n\n"
        ">board.out[01] LD_L=   0\n"
        "Ok\n>"
    )
    assert PICSimLabController._get_value(response, "board.out[01]") == "0"


def test_io_options_come_only_from_pic_sim_lab_info_and_pin_direction():
    options = PICSimLabController.io_options({
        "objects": (
            "Board: Example\nProcessor: atmega328p\n"
            "  board.in[00] Button=1\n"
            "  part[02].in[01] Switch=0\n"
            "  part[00].out[08] LED=0\n"
        ),
        "pins": (
            'pin[05] D I 1 200 0.000 "PD3"\n'
            'pin[19] D O 0 000 0.000 "PB5"\n'
            'pin[23] A I 0 000 2.700 "PC0"\n'
        ),
    })
    assert options["inputs"] == ["board.in[00]", "part[02].in[01]", "pin[5]", "pin[23]", "apin[23]"]
    assert options["outputs"] == ["part[00].out[08]", "pin[19]", "pinm[19]"]


def test_io_steps_set_explicit_inputs_sync_and_sample_outputs():
    port, received, thread = fake_server([
        "input set", "synchronized", "pin[19]= 1", "board.out[00] LED=0",
    ])
    controller = PICSimLabController(port=port, timeout=1)
    result = controller.execute_io_steps([{
        "name": "button pressed",
        "set": [{"object": "part[02].in[01]", "value": 0}],
        "sync_events": 1,
        "observe": ["pin[19]", "board.out[00]"],
    }])
    thread.join(timeout=2)
    assert received == [
        "set part[02].in[01] 0", "sync", "get pin[19]", "get board.out[00]",
    ]
    assert result[0]["outputs"] == {"pin[19]": "1", "board.out[00]": "0"}
    assert controller._get_value("apin[25]= 2.700\r\nOk\r\n>", "apin[25]") == "2.7"


def test_io_steps_reject_unmapped_objects_and_command_injection():
    controller = PICSimLabController()
    with pytest.raises(ValueError, match="Недопустимый объект"):
        controller.execute_io_steps([{
            "set": [{"object": "__import__('os')", "value": 0}],
            "observe": ["pin[1]"],
        }])
    with pytest.raises(ValueError, match="числом"):
        controller.execute_io_steps([{
            "set": [{"object": "pin[2]", "value": "0; exit"}],
            "observe": ["pin[1]"], "sync_events": 0,
        }])


def test_comparison_reports_observed_mismatch_without_claiming_equivalence():
    class StubController(PICSimLabController):
        def __init__(self):
            super().__init__()
            self.current = ""

        def launch_and_run(self, executable, firmware_path, expected_mcu):
            self.current = str(firmware_path)
            return {"mcu": expected_mcu}

        def execute_io_steps(self, steps):
            value = "1" if "original" in self.current else "0"
            return [{"name": "sample", "inputs": [], "sync_events": 1, "outputs": {"pin[1]": value}}]

        def set_simulation(self, running):
            return "Ok"

    report = StubController().compare_firmware_io(
        "", "original.hex", "reconstructed.hex", "atmega328p",
        [{"name": "sample", "set": [], "observe": ["pin[1]"]}],
    )
    assert report["matched_observations"] is False
    assert report["equivalence_proven"] is False
    assert report["mismatches"] == [{"step": 0, "object": "pin[1]", "original": "1", "reconstructed": "0"}]


def test_load_hex_rejects_missing_or_unsupported_file(tmp_path: Path):
    controller = PICSimLabController()
    with pytest.raises(FileNotFoundError):
        controller.load_hex(tmp_path / "missing.hex")
    file = tmp_path / "bad.txt"
    file.write_text("no", encoding="utf-8")
    with pytest.raises(ValueError, match="HEX/IHX/BIN"):
        controller.load_hex(file)
