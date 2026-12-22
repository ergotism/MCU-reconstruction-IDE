"""
Движок эмуляции микроконтроллеров.
Поддерживает внешний simavr (если установлен). При отсутствии simavr честно
возвращает статус недоступности (is_mock=True, success=False), чтобы исключить
ложноположительную поведенческую верификацию.
"""

from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, List, Optional, Tuple, Union

_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent

from core.mcu_profiles import MCU_PROFILES
from core.toolchain_finder import ToolchainFinder


def _win_creation_flags() -> int:
    return 0x08000000 if sys.platform == "win32" else 0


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
    engine: str = "simavr"
    is_mock: bool = False
    timed_out: bool = False
    # Stock simavr CLI wrapper currently does not drive UART/GPIO inputs or collect
    # GPIO output traces. Keep these capabilities explicit so empty outputs cannot
    # be mistaken for equivalent behavior.
    unsupported_inputs: List[str] = field(default_factory=list)
    gpio_output_observed: bool = False
    cycles_observed: bool = False


@dataclass
class StimulusSequence:
    """Набор входных стимулов для подачи в микроконтроллер во время эмуляции."""
    name: str = "Default Stimulus"
    uart_inputs: List[bytes] = field(default_factory=list)
    gpio_steps: List[Tuple[int, int, int]] = field(default_factory=list)  # (cycle_offset, pin_mask, val)
    timeout_cycles: int = 10000


class EmulatorEngine:
    """Движок эмуляции прошивок на базе simavr."""

    def __init__(self, toolchain: Optional[Any] = None, profile: Optional[Any] = None):
        self.toolchain = toolchain if toolchain is not None else ToolchainFinder.find_all_tools()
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

    def is_available(self) -> bool:
        """Возвращает True, если в системе найден реальный бинарник simavr."""
        return self._get_simavr_path() is not None

    def _get_gcc_mcu(self, mcu_type: Optional[str] = None) -> str:
        if mcu_type and mcu_type in MCU_PROFILES:
            return str(MCU_PROFILES[mcu_type].get("gcc_mcu", mcu_type))
        if mcu_type:
            return str(mcu_type)
        if isinstance(self.profile, dict):
            return str(self.profile.get("gcc_mcu") or self.profile.get("mcu") or "atmega328p")
        if isinstance(self.profile, str):
            return self.profile
        return str(getattr(self.profile, "gcc_mcu", None) or getattr(self.profile, "mcu", None) or "atmega328p")

    def _get_f_cpu(self, mcu_type: Optional[str] = None, f_cpu: Optional[int] = None) -> str:
        if f_cpu:
            return str(int(f_cpu))
        if mcu_type and MCU_PROFILES.get(mcu_type, {}).get("f_cpu"):
            return str(MCU_PROFILES[mcu_type]["f_cpu"])
        if isinstance(self.profile, dict):
            return str(self.profile.get("f_cpu") or self.profile.get("clock_hz") or 16000000)
        return str(getattr(self.profile, "f_cpu", None) or getattr(self.profile, "clock_hz", None) or 16000000)

    def run_execution(
        self,
        firmware_path: Union[str, Path],
        stimulus: Optional[StimulusSequence] = None,
        mcu_type: Optional[str] = None,
        f_cpu: Optional[int] = None,
    ) -> ExecutionResult:
        """Запускает прошивку в эмуляторе с заданными входными стимулами."""
        if stimulus is None:
            stimulus = StimulusSequence()

        fw_path = Path(firmware_path)
        if not fw_path.is_file():
            return ExecutionResult(
                success=False,
                engine="none",
                error_message=f"Файл прошивки не найден: {fw_path}",
            )

        simavr_path = self._get_simavr_path()
        if simavr_path is not None:
            return self._run_simavr(simavr_path, fw_path, stimulus, mcu_type=mcu_type, f_cpu=f_cpu)

        return self._run_unavailable(fw_path)

    def _run_simavr(
        self,
        simavr_path: Path,
        firmware_path: Path,
        stimulus: StimulusSequence,
        mcu_type: Optional[str] = None,
        f_cpu: Optional[int] = None,
    ) -> ExecutionResult:
        """Запуск через внешний simavr."""
        cmd = [
            str(simavr_path),
            "-m", self._get_gcc_mcu(mcu_type),
            "-f", self._get_f_cpu(mcu_type, f_cpu),
            str(firmware_path),
        ]

        unsupported_inputs: List[str] = []
        if stimulus.uart_inputs:
            unsupported_inputs.append("UART RX input is not driven by this simavr CLI wrapper.")
        if stimulus.gpio_steps:
            unsupported_inputs.append("GPIO input steps are not driven by this simavr CLI wrapper.")
        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=_win_creation_flags(),
                timeout=5.0,
            )
            return ExecutionResult(
                success=(proc.returncode == 0),
                uart_output=proc.stdout or b"",
                raw_logs=(proc.stderr or b"").decode("utf-8", errors="replace"),
                cycles_executed=0,
                exit_code=proc.returncode,
                engine="simavr",
                is_mock=False,
                timed_out=False,
                unsupported_inputs=unsupported_inputs,
                gpio_output_observed=False,
                cycles_observed=False,
                error_message="" if proc.returncode == 0 else f"simavr завершился с кодом {proc.returncode}",
            )
        except subprocess.TimeoutExpired as exc:
            # Сохраняем реальный перехваченный вывод, а не фиктивную константу
            raw_out = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout.encode("utf-8", errors="replace") if isinstance(exc.stdout, str) else b"")
            raw_err = exc.stderr if isinstance(exc.stderr, bytes) else (exc.stderr.encode("utf-8", errors="replace") if isinstance(exc.stderr, str) else b"")
            return ExecutionResult(
                success=True,
                uart_output=raw_out,
                raw_logs=raw_err.decode("utf-8", errors="replace"),
                cycles_executed=0,
                engine="simavr",
                is_mock=False,
                timed_out=True,
                unsupported_inputs=unsupported_inputs,
                gpio_output_observed=False,
                cycles_observed=False,
                error_message="Таймаут эмуляции simavr (типично для бесконечного цикла).",
            )
        except Exception as e:
            return ExecutionResult(
                success=False,
                engine="simavr",
                is_mock=False,
                error_message=f"Ошибка simavr: {e}",
            )

    @staticmethod
    def _run_unavailable(firmware_path: Path) -> ExecutionResult:
        """Честно сообщает об отсутствии simavr вместо фиктивного эхо-ответа."""
        return ExecutionResult(
            success=False,
            uart_output=b"",
            gpio_trace=[],
            cycles_executed=0,
            engine="unavailable",
            is_mock=True,
            error_message=(
                "simavr не установлен: реальная поведенческая эмуляция недоступна. "
                "Заглушка отключена, чтобы исключить ложную 100% эквивалентность."
            ),
            raw_logs=f"Skipped real execution for {firmware_path.name}: simavr not found.",
        )

    @staticmethod
    def _coerce_stimulus(item: Union[StimulusSequence, dict[str, Any]]) -> StimulusSequence:
        if isinstance(item, StimulusSequence):
            return item
        name = str(item.get("name", "Stimulus"))
        raw_input = item.get("input", "")
        if isinstance(raw_input, bytes):
            uart_inputs = [raw_input] if raw_input else []
        elif isinstance(raw_input, str) and raw_input:
            uart_inputs = [raw_input.encode("utf-8")]
        else:
            uart_inputs = []
        gpio_steps = list(item.get("gpio_steps") or [])
        timeout_cycles = int(item.get("timeout_cycles", 10000))
        return StimulusSequence(
            name=name,
            uart_inputs=uart_inputs,
            gpio_steps=gpio_steps,
            timeout_cycles=timeout_cycles,
        )

    def run_firmware_test(
        self,
        firmware_path: Union[str, Path],
        test_stimuli: List[Union[StimulusSequence, dict[str, Any]]],
        mcu_type: str = "atmega328p",
    ) -> dict[str, Any]:
        """Запускает серию стимулов на одной прошивке и возвращает структурированный отчёт."""
        if not test_stimuli:
            return {
                "success": False,
                "engine": "simavr" if self.is_available() else "unavailable",
                "is_mock": not self.is_available(),
                "results": [],
                "error": "Список тестовых стимулов пуст.",
            }

        results = []
        any_mock = False
        all_ok = True
        first_error = ""
        engine_name = "unavailable"

        for raw_stim in test_stimuli:
            stim = self._coerce_stimulus(raw_stim)
            res = self.run_execution(firmware_path, stim, mcu_type=mcu_type)
            engine_name = res.engine
            any_mock = any_mock or res.is_mock
            if not res.success:
                all_ok = False
                if not first_error:
                    first_error = res.error_message
            results.append({
                "name": stim.name,
                "success": res.success,
                "uart_output": res.uart_output,
                "gpio_trace": res.gpio_trace,
                "cycles_executed": res.cycles_executed,
                "cycles_observed": res.cycles_observed,
                "timed_out": res.timed_out,
                "unsupported_inputs": list(res.unsupported_inputs),
                "gpio_output_observed": res.gpio_output_observed,
                "error": res.error_message,
            })

        return {
            "success": all_ok and not any_mock,
            "engine": engine_name,
            "is_mock": any_mock,
            "results": results,
            "error": first_error,
        }
