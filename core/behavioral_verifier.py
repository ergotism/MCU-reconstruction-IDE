"""
Модуль поведенческой верификации прошивок (I/O Equivalence Testing).
Сравнивает наблюдаемое поведение оригинального и восстановленного бинарников.
Не выдаёт совпадение пустых/неполных наблюдений за доказательство эквивалентности.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent

from core.emulator.emulator_engine import EmulatorEngine, ExecutionResult, StimulusSequence

DEFAULT_TEST_SUITE: List[StimulusSequence] = [
    StimulusSequence(name="Boot / Idle", uart_inputs=[]),
    StimulusSequence(name="Ping", uart_inputs=[b"PING\r\n"]),
    StimulusSequence(name="Status", uart_inputs=[b"STATUS\r\n"]),
]


class BehavioralVerifier:
    """Верификатор функционального соответствия I/O оригинальной и восстановленной прошивок."""

    def __init__(self, emulator: Optional[EmulatorEngine] = None):
        self.emulator = emulator if emulator is not None else EmulatorEngine()

    def compare_executions(
        self,
        orig_res: ExecutionResult,
        recon_res: ExecutionResult,
    ) -> Dict[str, Any]:
        """Сравнивает только наблюдаемые каналы и сообщает о неполном покрытии."""
        base = {
            "equivalent": False,
            "inconclusive": False,
            "is_mock": bool(orig_res.is_mock or recon_res.is_mock),
            "match_percentage": 0.0,
            "uart_orig": orig_res.uart_output,
            "uart_recon": recon_res.uart_output,
            "gpio_orig": list(orig_res.gpio_trace),
            "gpio_recon": list(recon_res.gpio_trace),
            "cycles_orig": orig_res.cycles_executed if orig_res.cycles_observed else None,
            "cycles_recon": recon_res.cycles_executed if recon_res.cycles_observed else None,
        }
        if base["is_mock"]:
            base.update({
                "inconclusive": True,
                "reason": orig_res.error_message or recon_res.error_message or "Эмулятор недоступен (mock).",
            })
            return base

        if not orig_res.success or not recon_res.success:
            base["reason"] = (
                f"Ошибка выполнения: original={orig_res.error_message or 'нет подробностей'}, "
                f"reconstructed={recon_res.error_message or 'нет подробностей'}."
            )
            return base

        uart_observed = bool(orig_res.uart_output or recon_res.uart_output)
        gpio_observed = bool(orig_res.gpio_output_observed and recon_res.gpio_output_observed)
        unsupported_inputs = sorted(set(orig_res.unsupported_inputs + recon_res.unsupported_inputs))
        channels: list[bool] = []
        uart_match: Optional[bool] = None
        gpio_match: Optional[bool] = None

        if uart_observed:
            uart_match = orig_res.uart_output == recon_res.uart_output
            channels.append(uart_match)
        if gpio_observed:
            gpio_match = orig_res.gpio_trace == recon_res.gpio_trace
            channels.append(gpio_match)

        if not channels:
            base.update({
                "inconclusive": True,
                "uart_match": None,
                "gpio_match": None,
                "observed_match_percentage": None,
                "channels_observed": [],
                "unsupported_inputs": unsupported_inputs,
                "coverage_complete": False,
                "reason": (
                    "Нет наблюдаемого UART/GPIO-вывода. Совпадение двух пустых результатов "
                    "не подтверждает эквивалентность."
                ),
            })
            return base

        matched_count = sum(1 for matched in channels if matched)
        observed_match_pct = 100.0 * matched_count / len(channels)
        # The public score is strict: unobserved UART/GPIO channels do not earn
        # a pass. Keep the observed-only score separately for diagnostic value.
        match_pct = 100.0 * matched_count / 2.0
        observed_mismatch = any(not matched for matched in channels)
        missing_coverage = bool(unsupported_inputs) or not gpio_observed
        reasons: list[str] = []
        if observed_mismatch:
            reasons.append("Есть расхождения в наблюдаемых I/O-каналах.")
        if unsupported_inputs:
            reasons.extend(unsupported_inputs)
        if not gpio_observed:
            reasons.append("Трасса выходов GPIO не подключена в текущем адаптере simavr.")

        base.update({
            "equivalent": match_pct == 100.0 and not missing_coverage,
            "inconclusive": (not observed_mismatch) and missing_coverage,
            "match_percentage": match_pct,
            "observed_match_percentage": observed_match_pct,
            "uart_match": uart_match,
            "gpio_match": gpio_match,
            "channels_observed": (["UART"] if uart_observed else []) + (["GPIO"] if gpio_observed else []),
            "unsupported_inputs": unsupported_inputs,
            "coverage_complete": not missing_coverage,
            "reason": " ".join(reasons),
        })
        return base

    def run_full_verification(
        self,
        orig_bin: Union[str, Path],
        recon_bin: Union[str, Path],
        stimuli: List[StimulusSequence],
        mcu_type: Optional[str] = None,
        f_cpu: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Запускает серию стимулов; неполное наблюдение не считается успешным тестом."""
        if not stimuli:
            return {
                "all_passed": False,
                "is_mock": False,
                "inconclusive": True,
                "average_match_percentage": 0.0,
                "test_count": 0,
                "details": [],
                "reason": "Список тестовых стимулов пуст.",
            }

        results = []
        all_passed = True
        any_mock = False
        any_inconclusive = False
        first_reason = ""

        for stim in stimuli:
            r_orig = self.emulator.run_execution(orig_bin, stim, mcu_type=mcu_type, f_cpu=f_cpu)
            r_recon = self.emulator.run_execution(recon_bin, stim, mcu_type=mcu_type, f_cpu=f_cpu)
            cmp_res = self.compare_executions(r_orig, r_recon)
            cmp_res["stimulus_name"] = stim.name
            results.append(cmp_res)

            any_mock = any_mock or bool(cmp_res.get("is_mock"))
            any_inconclusive = any_inconclusive or bool(cmp_res.get("inconclusive"))
            if not cmp_res["equivalent"]:
                all_passed = False
                if not first_reason and cmp_res.get("reason"):
                    first_reason = str(cmp_res["reason"])

        avg_pct = sum(float(r["match_percentage"]) for r in results) / len(results)
        return {
            "all_passed": all_passed,
            "is_mock": any_mock,
            "inconclusive": any_inconclusive,
            "average_match_percentage": avg_pct,
            "test_count": len(stimuli),
            "details": results,
            "reason": first_reason,
        }

    def verify_io_equivalence(
        self,
        original_hex: Union[str, Path],
        reconstructed_hex: Union[str, Path],
        test_suite: Optional[List[Union[StimulusSequence, Dict[str, Any]]]] = None,
        mcu_type: str = "atmega328p",
        f_cpu: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Контрактный метод для GUI и тестов этапа 4."""
        raw_suite = DEFAULT_TEST_SUITE if test_suite is None else test_suite
        stimuli = [self.emulator._coerce_stimulus(item) for item in raw_suite]
        full = self.run_full_verification(
            original_hex, reconstructed_hex, stimuli, mcu_type=mcu_type, f_cpu=f_cpu
        )
        diff_report = [d for d in full["details"] if not d.get("equivalent")]
        is_mock = bool(full.get("is_mock"))
        inconclusive = bool(full.get("inconclusive"))
        return {
            "success": not is_mock and not inconclusive and bool(full["test_count"] > 0),
            "is_io_match": bool(full["all_passed"]),
            "match_percent": float(full["average_match_percentage"]),
            "engine": "simavr" if self.emulator.is_available() else "unavailable",
            "is_mock": is_mock,
            "inconclusive": inconclusive,
            "diff_report": diff_report,
            "details": full["details"],
            "reason": str(full.get("reason", "")),
        }
