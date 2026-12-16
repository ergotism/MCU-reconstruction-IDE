# core/backends/base_backend.py
from abc import ABC, abstractmethod
from pathlib import Path


class BaseBackend(ABC):
    """Абстрактный интерфейс платформы МК для дизассемблирования и сборки."""

    @abstractmethod
    def check_tools(self) -> tuple[bool, list[str]]:
        """Проверяет доступность необходимых CLI-утилит: (ok, missing_tools)."""

    @abstractmethod
    def disassemble(
        self,
        input_firmware: Path,
        output_asm: Path | None = None,
        mcu_type: str = "atmega328p",
    ) -> dict:
        """Дизассемблирует прошивку (.hex/.bin) в собираемый .asm и структурированные метаданные."""

    @abstractmethod
    def assemble(
        self,
        asm_path: Path,
        output_path: Path,
        mcu_type: str = "atmega328p",
        segments: list[dict] | None = None,
    ) -> dict:
        """Собирает .asm обратно в .hex или .bin для верификации бит-в-бит."""

    @abstractmethod
    def round_trip_verify(
        self,
        original_firmware: Path,
        asm_output: Path,
        reassembled_output: Path,
        mcu_type: str = "atmega328p",
    ) -> dict:
        """Полный цикл: дизассемблирование -> обратная сборка -> битовая верификация."""
