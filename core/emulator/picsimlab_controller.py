"""Optional controller for a locally installed PICSimLab instance.

PICSimLab remains an external application; this module only uses its documented
TCP remote-control protocol and never invokes a shell.
"""
from __future__ import annotations

import socket
import subprocess
import sys
import time
from pathlib import Path


class PICSimLabError(RuntimeError):
    pass


class PICSimLabController:
    def __init__(self, host: str = "127.0.0.1", port: int = 5000, timeout: float = 2.0):
        self.host = host
        self.port = int(port)
        self.timeout = float(timeout)

    def request(self, command: str) -> str:
        command = str(command).strip()
        if not command or any(ch in command for ch in "\r\n\x00"):
            raise ValueError("PICSimLab command must be a single non-empty line")
        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                sock.sendall(command.encode("utf-8") + b"\n")
                chunks: list[bytes] = []
                while sum(map(len, chunks)) < 1_000_000:
                    try:
                        chunk = sock.recv(4096)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    chunks.append(chunk)
                    text = b"".join(chunks).decode("utf-8", errors="replace")
                    if "\r\n>" in text and ("\r\nOk\r\n>" in text or "\r\nERROR\r\n>" in text):
                        break
                    if "\nOk\n" in text or text.endswith("Ok\n") or text.endswith("Ok"):
                        break
        except OSError as exc:
            raise PICSimLabError(f"Не удалось подключиться к PICSimLab на {self.host}:{self.port}: {exc}") from exc
        response = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not response:
            raise PICSimLabError("PICSimLab не вернул ответ на команду.")
        if any(line.strip().upper() == "ERROR" for line in response.splitlines()):
            raise PICSimLabError(f"PICSimLab отклонил команду {command!r}: {response}")
        return response

    def get_info(self) -> str:
        return self.request("info")

    def load_hex(self, firmware_path: str | Path) -> str:
        path = Path(firmware_path).expanduser().resolve()
        if not path.is_file():
            raise FileNotFoundError(f"HEX не найден: {path}")
        if path.suffix.lower() not in {".hex", ".ihx", ".bin"}:
            raise ValueError("Для PICSimLab выберите HEX/IHX/BIN образ.")
        # Avoid command-line injection through the line-oriented control protocol.
        # PICSimLab's rcontrol parser passes all bytes after `loadhex ` to
        # LoadHexFile verbatim; quotes become part of the filename. Forward
        # slashes are accepted by Windows file APIs and avoid escape ambiguity.
        arg = path.as_posix()
        if any(ch in arg for ch in "\r\n\x00"):
            raise ValueError("Недопустимый путь к прошивке.")
        return self.request(f"loadhex {arg}")

    def launch_and_run(self, executable: str | Path, firmware_path: str | Path, expected_mcu: str) -> dict[str, str]:
        """Connect to PICSimLab, launching it if needed; load and start a HEX.

        The existing PICSimLab workspace/board is preserved. MCU mismatch is
        reported and stops before loading so the IDE never guesses a target.
        """
        app = Path(executable).expanduser() if str(executable).strip() else None
        process = None
        try:
            info = self.get_info()
        except PICSimLabError:
            if app is None or not app.is_file():
                raise PICSimLabError("PICSimLab не запущен; укажите путь к PICSimLab.exe в настройках.")
            flags = 0x00000008 if sys.platform == "win32" else 0  # DETACHED_PROCESS
            process = subprocess.Popen(
                [str(app)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, close_fds=(sys.platform != "win32"), creationflags=flags,
            )
            deadline = time.monotonic() + 20.0
            last_error = ""
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise PICSimLabError(f"PICSimLab завершился при запуске (код {process.returncode}).")
                try:
                    info = self.get_info()
                    break
                except PICSimLabError as exc:
                    last_error = str(exc)
                    time.sleep(0.25)
            else:
                raise PICSimLabError(f"PICSimLab запущен, но remote control недоступен: {last_error}")

        processor = ""
        for line in info.splitlines():
            if line.strip().lower().startswith("processor:"):
                processor = line.split(":", 1)[1].strip().lower()
                break
        expected = str(expected_mcu).strip().lower()
        if processor and processor != expected:
            raise PICSimLabError(
                f"В PICSimLab выбрана модель {processor}, а IDE ожидает {expected}. "
                "Выберите правильную плату/MCU в PICSimLab; автоматическая замена не выполнялась."
            )
        if not processor:
            raise PICSimLabError("Не удалось определить MCU из ответа PICSimLab info; HEX не загружен.")

        loaded = self.load_hex(firmware_path)
        reset = self.reset()
        started = self.set_simulation(True)
        return {"info": info, "load": loaded, "reset": reset, "start": started, "mcu": processor}

    def reset(self) -> str:
        return self.request("reset")

    def set_simulation(self, running: bool) -> str:
        return self.request(f"sim {'start' if running else 'stop'}")
