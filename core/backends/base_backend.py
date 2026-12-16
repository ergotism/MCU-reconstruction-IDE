# core/backends/base_backend.py
from abc import ABC, abstractmethod
from pathlib import Path


class BaseBackend(ABC):
    """Абстрактный интерфейс платформы МК для дизассемблирования и сборки."""

    @abstractmethod
    def check_tools(self) -> tuple[bool, list[str]]:
        """Проверяет доступность необходимых CLI-утилит."""

    @abstractmethod
    def disassemble(self, input_firmware: Path, output_asm: Path, mcu_type: str) -> dict:
        """Дизассемблирует прошивку (.hex/.bin) в собираемый .asm + метаданные."""

    @abstractmethod
    def assemble(
        self,
        asm_path: Path,
        output_hex: Path,
        mcu_type: str,
        segments: list[dict] | None = None,
    ) -> dict:
        """Собирает .asm обратно в .hex для верификации бит-в-бит."""

    @abstractmethod
    def round_trip_verify(
        self,
        original_firmware: Path,
        asm_output: Path,
        reassembled_hex: Path,
        mcu_type: str,
    ) -> dict:
        """Полный цикл: дизассемблирование -> обратная сборка -> битовая верификация."""
        