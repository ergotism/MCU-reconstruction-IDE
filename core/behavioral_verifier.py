"""
Модуль поведенческой верификации прошивок (I/O Equivalence Testing).
Сравнивает поведение оригинального дампа и восстановленного бинарника на одинаковых стимулах.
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
    """Верификатор функционального соответствия выходов оригинальной и восстановленной прошивок."""

    def __init__(self, emulator: Optional[EmulatorEngine] = None):
        self.emulator = emulator if emulator is not None else EmulatorEngine()

    def compare_executions(
        self,
        orig_res: ExecutionResult,
        recon_res: ExecutionResult,
    ) -> Dict[str, Any]:
        """Сравнивает два результата выполнения и выдаёт отчёт эквивалентности."""
        if orig_res.is_mock or recon_res.is_mock:
            return {
                "equivalent": False,
                "inconclusive": True,
                "is_mock": True,
                "match_percentage": 0.0,
                "reason": orig_res.error_message or recon_res.error_message or "Эмулятор недоступен (mock).",
                "uart_orig": orig_res.uart_output,
                "uart_recon": recon_res.uart_output,
            }

        if not orig_res.success or not recon_res.success:
            return {
                "equivalent": False,
                "inconclusive": False,
                "is_mock": False,
                "match_percentage": 0.0,
                "reason": f"Execution failure: orig={orig_res.error_message}, recon={recon_res.error_message}",
                "uart_orig": orig_res.uart_output,
                "uart_recon": recon_res.uart_output,
            }

        # Если оба прогона оборвались по таймауту без какого-либо наблюдаемого I/O — нельзя
        # заявлять 100% эквивалентность (иначе любые два бесконечных цикла «совпадут»).
        no_observable_io = (
            not orig_res.uart_output
            and not recon_res.uart_output
            and not orig_res.gpio_trace
            and not recon_res.gpio_trace
        )
        if orig_res.timed_out and recon_res.timed_out and no_observable_io:
            return {
                "equivalent": False,
                "inconclusive": True,
                "is_mock": False,
                "match_percentage": 0.0,
                "reason": "Нет наблюдаемого I/O вывода до таймаута simavr (результат недостоверен).",
                "uart_orig": b"",
                "uart_recon": b"",
            }

        uart_match = orig_res.uart_output == recon_res.uart_output
        gpio_match = orig_res.gpio_trace == recon_res.gpio_trace

        score = (1.0 if uart_match else 0.0) + (1.0 if gpio_match else 0.0)
        match_pct = (score / 2.0) * 100.0

        return {
            "equivalent": match_pct == 100.0,
            "inconclusive": False,
            "is_mock": False,
            "match_percentage": match_pct,
            "uart_match": uart_match,
            "gpio_match": gpio_match,
            "cycles_orig": orig_res.cycles_executed,
            "cycles_recon": recon_res.cycles_executed,
            "uart_orig": orig_res.uart_output,
            "uart_recon": recon_res.uart_output,
            "reason": "" if match_pct == 100.0 else "Обнаружены расхождения в I/O выводе.",
        }

    def run_full_verification(
        self,
        orig_bin: Union[str, Path],
        recon_bin: Union[str, Path],
        stimuli: List[StimulusSequence],
        mcu_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Запускает серию тестовых стимулов и строит итоговый отчёт."""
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
            r_orig = self.emulator.run_execution(orig_bin, stim, mcu_type=mcu_type)
            r_recon = self.emulator.run_execution(recon_bin, stim, mcu_type=mcu_type)

            cmp_res = self.compare_executions(r_orig, r_recon)
            cmp_res["stimulus_name"] = stim.name
            results.append(cmp_res)

            any_mock = any_mock or bool(cmp_res.get("is_mock"))
            any_inconclusive = any_inconclusive or bool(cmp_res.get("inconclusive"))
            if not cmp_res["equivalent"]:
                all_passed = False
                if not first_reason and cmp_res.get("reason"):
                    first_reason = str(cmp_res["reason"])

        avg_pct = sum(r["match_percentage"] for r in results) / len(results)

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
    ) -> Dict[str, Any]:
        """Контрактный метод для GUI и тестов этапа 4."""
        raw_suite = DEFAULT_TEST_SUITE if test_suite is None else test_suite
        stimuli = [self.emulator._coerce_stimulus(item) for item in raw_suite]

        full = self.run_full_verification(
            original_hex,
            reconstructed_hex,
            stimuli,
            mcu_type=mcu_type,
        )

        diff_report = [d for d in full["details"] if not d.get("equivalent")]
        is_mock = bool(full.get("is_mock"))
        return {
            "success": not is_mock and bool(full["test_count"] > 0),
            "is_io_match": bool(full["all_passed"]),
            "match_percent": float(full["average_match_percentage"]),
            "engine": "simavr" if self.emulator.is_available() else "unavailable",
            "is_mock": is_mock,
            "inconclusive": bool(full.get("inconclusive")),
            "diff_report": diff_report,
            "details": full["details"],
            "reason": str(full.get("reason", "")),
        }
