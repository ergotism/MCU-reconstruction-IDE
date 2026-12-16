"""
Модуль поведенческой верификации прошивок (I/O Equivalence Testing).
Сравнивает поведение оригинального дампа и сгенерированного AI C++ бинарника на одинаковых стимулах.
"""

import sys
from pathlib import Path
from typing import Dict, Any, List, Optional

_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent

from core.emulator.emulator_engine import EmulatorEngine, ExecutionResult, StimulusSequence


class BehavioralVerifier:
    """Верификатор функционального соответствия выходов оригинальной и восстановленной прошивок."""

    def __init__(self, emulator: Optional[EmulatorEngine] = None):
        self.emulator = emulator if emulator is not None else EmulatorEngine()
        

    def compare_executions(self, orig_res: ExecutionResult, recon_res: ExecutionResult) -> Dict[str, Any]:
        """Сравнивает два результата выполнения и выдает отчет эквивалентности."""
        if not orig_res.success or not recon_res.success:
            return {
                "equivalent": False,
                "match_percentage": 0.0,
                "reason": f"Execution failure: orig={orig_res.error_message}, recon={recon_res.error_message}",
                "uart_orig": orig_res.uart_output,
                "uart_recon": recon_res.uart_output
            }

        # 1. Сравнение UART вывода
        uart_match = (orig_res.uart_output == recon_res.uart_output)

        # 2. Сравнение GPIO трассировки
        gpio_match = (orig_res.gpio_trace == recon_res.gpio_trace)

        # Вычисление процента совпадения
        score = 0.0
        total_checks = 2
        if uart_match:
            score += 1.0
        if gpio_match:
            score += 1.0

        match_pct = (score / total_checks) * 100.0

        return {
            "equivalent": (match_pct == 100.0),
            "match_percentage": match_pct,
            "uart_match": uart_match,
            "gpio_match": gpio_match,
            "cycles_orig": orig_res.cycles_executed,
            "cycles_recon": recon_res.cycles_executed,
            "uart_orig": orig_res.uart_output,
            "uart_recon": recon_res.uart_output
        }

    def run_full_verification(
        self,
        orig_bin: Path,
        recon_bin: Path,
        stimuli: List[StimulusSequence]
    ) -> Dict[str, Any]:
        """Запускает серию тестовых стимулов и строит итоговый отчет."""
        results = []
        all_passed = True

        for stim in stimuli:
            r_orig = self.emulator.run_execution(orig_bin, stim)
            r_recon = self.emulator.run_execution(recon_bin, stim)

            cmp_res = self.compare_executions(r_orig, r_recon)
            cmp_res["stimulus_name"] = stim.name
            results.append(cmp_res)

            if not cmp_res["equivalent"]:
                all_passed = False

        avg_pct = sum(r["match_percentage"] for r in results) / max(len(results), 1)

        return {
            "all_passed": all_passed,
            "average_match_percentage": avg_pct,
            "test_count": len(stimuli),
            "details": results
        }