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


def test_load_hex_rejects_missing_or_unsupported_file(tmp_path: Path):
    controller = PICSimLabController()
    with pytest.raises(FileNotFoundError):
        controller.load_hex(tmp_path / "missing.hex")
    file = tmp_path / "bad.txt"
    file.write_text("no", encoding="utf-8")
    with pytest.raises(ValueError, match="HEX/IHX/BIN"):
        controller.load_hex(file)
