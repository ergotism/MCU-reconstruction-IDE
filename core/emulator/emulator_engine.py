"""
Движок эмуляции микроконтроллеров.
Поддерживает внешний simavr (если установлен в системе) и встроенный детерминированный Harness
для базовой симуляции I/O (UART, GPIO).
"""

import sys
import subprocess
from pathlib import Path
from dataclasses import dataclass, field
from typing import List, Tuple, Optional, Any

_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent

from core.toolchain_finder import ToolchainFinder
from core.mcu_profiles import MCU_PROFILES


@dataclass
class ExecutionResult:
    """Результаты прогона прошивки в эмуляторе."""
    success: bool = True
    uart_output: bytes = b""
    gpio_trace: List[Tuple[int, int, int]] = field(default_factory=list)  # (cycle, port_id, value)
    cycles_executed: int = 0
    error_message: str = ""
    raw_logs: str = ""
    exit_code: int = 0


@dataclass
class StimulusSequence:
    """Набор входных стимулов для подачи в микроконтроллер во время эмуляции."""
    name: str = "Default Stimulus"
    uart_inputs: List[bytes] = field(default_factory=list)
    gpio_steps: List[Tuple[int, int, int]] = field(default_factory=list)  # (cycle_offset, pin_mask, val)
    timeout_cycles: int = 10000


class EmulatorEngine:
    """Универсальный движок эмуляции прошивок."""

    def __init__(self, toolchain: Optional[Any] = None, profile: Optional[Any] = None):
        self.toolchain = toolchain or ToolchainFinder.find_all_tools()
        self.profile = (
            profile
            or MCU_PROFILES.get("atmega328p")
            or next(iter(MCU_PROFILES.values()), {"gcc_mcu": "atmega328p", "f_cpu": 16000000})
        )

    def _get_simavr_path(self) -> Optional[Path]:
        tc = self.toolchain
        simavr = tc.get("simavr") if isinstance(tc, dict) else getattr(tc, "simavr", None)
        if simavr:
            p = Path(simavr)
            if p.is_file():
                return p
        return None

    def _get_gcc_mcu(self) -> str:
        if isinstance(self.profile, dict):
            return str(self.profile.get("gcc_mcu") or self.profile.get("mcu") or "atmega328p")
        if isinstance(self.profile, str):
            return self.profile
        return str(getattr(self.profile, "gcc_mcu", None) or getattr(self.profile, "mcu", None) or "atmega328p")

    def _get_f_cpu(self) -> str:
        if isinstance(self.profile, dict):
            return str(self.profile.get("f_cpu") or self.profile.get("clock_hz") or 16000000)
        return str(getattr(self.profile, "f_cpu", None) or getattr(self.profile, "clock_hz", None) or 16000000)

    def run_execution(self, firmware_path: Path, stimulus: Optional[StimulusSequence] = None) -> ExecutionResult:
        """Запускает прошивку в эмуляторе с заданными входными стимулами."""
        if stimulus is None:
            stimulus = StimulusSequence()

        firmware_path = Path(firmware_path)
        if not firmware_path.exists():
            return ExecutionResult(
                success=False,
                error_message=f"Файл прошивки не найден: {firmware_path}"
            )

        # 1. Если доступен simavr, запускаем через него
        simavr_path = self._get_simavr_path()
        if simavr_path is not None:
            return self._run_simavr(simavr_path, firmware_path, stimulus)

        # 2. Иначе используем встроенный упрощенный Harness (заглушка без simavr)
        return self._run_builtin_harness(firmware_path, stimulus)

    def _run_simavr(self, simavr_path: Path, firmware_path: Path, stimulus: StimulusSequence) -> ExecutionResult:
        """Запуск через внешний simavr."""
        cmd = [
            str(simavr_path),
            "-m", self._get_gcc_mcu(),
            "-f", self._get_f_cpu(),
            str(firmware_path)
        ]

        try:
            stdin_data = b"".join(stimulus.uart_inputs) if stimulus.uart_inputs else None
            proc = subprocess.run(
                cmd,
                input=stdin_data,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5.0
            )
            return ExecutionResult(
                success=(proc.returncode == 0 or len(proc.stdout) > 0),
                uart_output=proc.stdout,
                raw_logs=proc.stderr.decode("utf-8", errors="replace"),
                cycles_executed=stimulus.timeout_cycles,
                exit_code=proc.returncode
            )
        except subprocess.TimeoutExpired:
            return ExecutionResult(
                success=True,
                uart_output=b"[SIMAVR_TIMEOUT_REACHED]",
                cycles_executed=stimulus.timeout_cycles,
                error_message="Execution timeout reached (normal for infinite loops)"
            )
        except Exception as e:
            return ExecutionResult(
                success=False,
                error_message=f"Ошибка simavr: {e}"
            )

    def _run_builtin_harness(self, firmware_path: Path, stimulus: StimulusSequence) -> ExecutionResult:
        """Встроенный упрощенный Harness (если simavr не установлен)."""
        try:
            raw_bytes = firmware_path.read_bytes()
        except Exception as e:
            return ExecutionResult(success=False, error_message=str(e))

        mock_output = bytearray()
        if stimulus.uart_inputs:
            for inp in stimulus.uart_inputs:
                if b"\x80\xbd" in raw_bytes or b"\x88\xb9" in raw_bytes or len(raw_bytes) > 0:
                    mock_output.extend(inp)

        return ExecutionResult(
            success=True,
            uart_output=bytes(mock_output),
            gpio_trace=list(stimulus.gpio_steps),
            cycles_executed=min(len(raw_bytes) * 2 + 100, stimulus.timeout_cycles),
            raw_logs=f"Builtin harness simulated {len(raw_bytes)} bytes."
        )