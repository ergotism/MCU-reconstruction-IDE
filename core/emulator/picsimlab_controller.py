"""Optional controller for a locally installed PICSimLab instance.

PICSimLab remains an external application; this module only uses its documented
TCP remote-control protocol and never invokes a shell.
"""
from __future__ import annotations

import hashlib
import socket
import subprocess
import re
import sys
from decimal import Decimal, InvalidOperation
import time
from pathlib import Path
from typing import Any, Mapping, Sequence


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

    def get_pin_info(self) -> str:
        return self.request("pinsl")

    def get_io_inventory(self) -> dict[str, str]:
        """Return PICSimLab's own object and physical-pin listings verbatim."""
        return {"objects": self.get_info(), "pins": self.get_pin_info()}

    @staticmethod
    def io_options(inventory: Mapping[str, str]) -> dict[str, list[str]]:
        """Extract only object IDs explicitly advertised by PICSimLab."""
        inputs: list[str] = []
        outputs: list[str] = []
        object_re = re.compile(r"^\s*(board\.(in|out)\[\d{2}\]|part\[\d{2}\]\.(in|out)\[\d{2}\])")
        for line in str(inventory.get("objects", "")).splitlines():
            match = object_re.match(line)
            if match:
                obj = match.group(1)
                direction = match.group(2) or match.group(3)
                (inputs if direction == "in" else outputs).append(obj)

        # PICSimLab's pinsl format explicitly labels direction (I/O) and pin
        # class (D/A). We expose these exact physical pin IDs; we do not infer
        # board wiring or Arduino pin aliases.
        pin_re = re.compile(r"^\s*pin\[(\d+)\]\s+([A-Z])\s+([IO])\b")
        for line in str(inventory.get("pins", "")).splitlines():
            match = pin_re.match(line)
            if not match:
                continue
            number, pin_class, direction = match.groups()
            number = str(int(number))
            if direction == "I":
                inputs.append(f"pin[{number}]")
                if pin_class == "A":
                    inputs.append(f"apin[{number}]")
            else:
                outputs.append(f"pin[{number}]")
                outputs.append(f"pinm[{number}]")
        return {
            "inputs": list(dict.fromkeys(inputs)),
            "outputs": list(dict.fromkeys(outputs)),
        }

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

    @staticmethod
    def _validate_io_object(obj: str, *, for_input: bool) -> str:
        token = str(obj).strip()
        allowed = (
            r"(?:pin|apin|board\.in|part\[\d{2}\]\.in)"
            if for_input else
            r"(?:pin|apin|pinm|board\.out|part\[\d{2}\]\.out)"
        )
        if not re.fullmatch(allowed + r"\[\d{1,3}\]", token):
            raise ValueError(f"Недопустимый объект PICSimLab: {obj!r}")
        return token

    @staticmethod
    def _validate_io_value(value: Any) -> str:
        token = str(value).strip()
        if not re.fullmatch(r"-?(?:\d+(?:\.\d*)?|\.\d+)", token):
            raise ValueError(f"I/O значение должно быть числом: {value!r}")
        return token

    @staticmethod
    def _get_value(response: str, obj: str) -> str:
        for line in response.splitlines():
            # Remote Control responses may include the startup banner/help and
            # echo the result as `>board.out[01] LD_L=   0`.
            clean = line.strip()
            if clean.startswith(">"):
                clean = clean[1:].lstrip()
            if clean.startswith(obj) and "=" in clean:
                raw_value = clean.split("=", 1)[1].strip().split()[0]
                try:
                    number = Decimal(raw_value)
                except InvalidOperation:
                    return raw_value
                return "0" if number == 0 else format(number.normalize(), "f")
        raise PICSimLabError(f"Не удалось разобрать значение объекта {obj!r}: {response}")

    def execute_io_steps(self, steps: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        """Apply explicit input changes and sample explicitly named outputs.

        Each step is {name, set:[{object,value}], sync_events, observe:[object]}.
        No physical pin mapping is inferred by this adapter.
        """
        if not steps:
            raise ValueError("I/O-сценарий не содержит шагов.")
        results: list[dict[str, Any]] = []
        for index, step in enumerate(steps):
            name = str(step.get("name") or f"step-{index + 1}")
            inputs = step.get("set", [])
            outputs = step.get("observe", [])
            sync_events = int(step.get("sync_events", 1))
            if not isinstance(inputs, list) or not isinstance(outputs, list) or not outputs:
                raise ValueError(f"Шаг {name!r}: set должен быть списком, observe — непустым списком.")
            if not (0 <= sync_events <= 10000):
                raise ValueError(f"Шаг {name!r}: sync_events должен быть в диапазоне 0..10000.")

            applied = []
            for item in inputs:
                if not isinstance(item, Mapping) or "object" not in item or "value" not in item:
                    raise ValueError(f"Шаг {name!r}: некорректное описание входа.")
                obj = self._validate_io_object(str(item["object"]), for_input=True)
                value = self._validate_io_value(item["value"])
                response = self.request(f"set {obj} {value}")
                applied.append({"object": obj, "value": value, "response": response})

            for _ in range(sync_events):
                self.request("sync")

            observed = {}
            for raw_obj in outputs:
                obj = self._validate_io_object(str(raw_obj), for_input=False)
                observed[obj] = self._get_value(self.request(f"get {obj}"), obj)
            results.append({"name": name, "inputs": applied, "sync_events": sync_events, "outputs": observed})
        return results

    def _capture_inputs(self, objects: Sequence[str], failed: list[str]) -> dict[str, str]:
        values: dict[str, str] = {}
        for obj in objects:
            try:
                value = self._validate_io_value(self._get_value(self.request(f"get {obj}"), obj))
            except (PICSimLabError, ValueError):
                failed.append(obj)
                continue
            values[obj] = value
        return values

    def _restore_inputs(self, values: Mapping[str, str], failed: list[str]) -> None:
        for obj, value in values.items():
            try:
                self.request(f"set {obj} {value}")
            except PICSimLabError:
                failed.append(obj)

    def compare_firmware_io(
        self,
        executable: str | Path,
        original_hex: str | Path,
        reconstructed_hex: str | Path,
        expected_mcu: str,
        steps: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any]:
        """Run identical declared I/O steps on two HEX images and compare samples.

        Inputs changed by the scenario are restored to the values they had before
        the first run, so both firmware images start from the same board state.
        If an initial value cannot be captured or restored, the result is marked
        inconclusive instead of matching.
        """
        input_objects = list(dict.fromkeys(
            self._validate_io_object(str(item["object"]), for_input=True)
            for step in steps
            for item in (step.get("set") or [])
            if isinstance(item, Mapping) and "object" in item
        ))
        initial: dict[str, str] = {}
        unrestored: list[str] = []
        runs = []
        for label, firmware in (("original", original_hex), ("reconstructed", reconstructed_hex)):
            if label == "reconstructed":
                # Прошивка может читать входы сразу после сброса; неудачу учтёт повтор ниже.
                self._restore_inputs(initial, [])
            self.launch_and_run(executable, firmware, expected_mcu)
            try:
                if label == "original":
                    initial = self._capture_inputs(input_objects, unrestored)
                else:
                    self._restore_inputs(initial, unrestored)
                observed = self.execute_io_steps(steps)
            finally:
                self.set_simulation(False)
            run: dict[str, Any] = {"label": label, "steps": observed}
            if Path(firmware).is_file():
                run["firmware_sha256"] = hashlib.sha256(Path(firmware).read_bytes()).hexdigest()
            runs.append(run)
        self._restore_inputs(initial, unrestored)

        mismatches = []
        for index, (left, right) in enumerate(zip(runs[0]["steps"], runs[1]["steps"])):
            if left["name"] != right["name"]:
                mismatches.append({"step": index, "field": "name", "original": left["name"], "reconstructed": right["name"]})
            objects = sorted(set(left["outputs"]) | set(right["outputs"]))
            for obj in objects:
                a, b = left["outputs"].get(obj), right["outputs"].get(obj)
                if a != b:
                    mismatches.append({"step": index, "object": obj, "original": a, "reconstructed": b})
        if len(runs[0]["steps"]) != len(runs[1]["steps"]):
            mismatches.append({"field": "step_count", "original": len(runs[0]["steps"]), "reconstructed": len(runs[1]["steps"])})
        return {
            "format": "picsimlab-io-comparison-v1",
            "matched_observations": not mismatches and not unrestored,
            "inconclusive": bool(unrestored),
            "unrestored_inputs": list(dict.fromkeys(unrestored)),
            "equivalence_proven": False,
            "mismatch_count": len(mismatches),
            "mismatches": mismatches,
            "runs": runs,
            "scope_note": "Only explicitly listed I/O objects at sampled synchronization points were compared; this is not whole-firmware equivalence proof.",
        }
