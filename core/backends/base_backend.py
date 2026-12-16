# core/backends/base_backend.py
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


class BaseBackend(ABC):
    """Абстрактный интерфейс платформы МК/ЭБУ для дизассемблирования и (опционально) сборки."""

    backend_id: str = "base"
    display_name: str = "Base Backend"
    supported_architectures: Tuple[str, ...] = ()
    supports_assembly: bool = True
    supports_decompile: bool = False

    def capabilities(self) -> Dict[str, bool]:
        return {
            "disassemble": True,
            "assemble": bool(self.supports_assembly),
            "round_trip": bool(self.supports_assembly),
            "call_graph": True,
            "decompile": bool(self.supports_decompile),
        }

    def supports_mcu(self, architecture: str) -> bool:
        return not self.supported_architectures or architecture.lower() in self.supported_architectures

    @abstractmethod
    def check_tools(self, mcu_type: Optional[str] = None) -> tuple[bool, list[str]]:
        """Проверяет доступность необходимых CLI-утилит/библиотек: (ok, missing_tools)."""

    @abstractmethod
    def disassemble(
        self,
        input_firmware: Union[str, Path],
        output_asm: Optional[Union[str, Path]] = None,
        mcu_type: str = "atmega328p",
    ) -> dict[str, Any]:
        """Дизассемблирует прошивку (.hex/.bin) в листинг и структурированные метаданные."""

    @abstractmethod
    def assemble(
        self,
        asm_path: Union[str, Path],
        output_path: Union[str, Path],
        mcu_type: str = "atmega328p",
        segments: Optional[List[dict]] = None,
    ) -> dict[str, Any]:
        """Собирает .asm обратно в .hex или .bin для верификации бит-в-бит."""

    @abstractmethod
    def round_trip_verify(
        self,
        original_firmware: Union[str, Path],
        asm_output: Union[str, Path],
        reassembled_output: Union[str, Path],
        mcu_type: str = "atmega328p",
    ) -> dict[str, Any]:
        """Полный цикл: дизассемблирование -> обратная сборка -> битовая верификация."""

    def verify_asm_file(
        self,
        original_firmware: Union[str, Path],
        asm_file: Union[str, Path],
        reassembled_output: Union[str, Path],
        mcu_type: str = "atmega328p",
        segments: Optional[List[dict]] = None,
    ) -> dict[str, Any]:
        """Пересобирает отредактированный .asm и сверяет с оригиналом."""
        if not self.supports_assembly:
            return {
                "success": False,
                "is_verified": False,
                "error": f"Бэкенд '{self.display_name}' работает в режиме только чтения (сборка не поддерживается).",
            }
        asm_res = self.assemble(asm_file, reassembled_output, mcu_type=mcu_type, segments=segments)
        if not asm_res.get("success"):
            return {
                "success": False,
                "is_verified": False,
                "stage": "assemble",
                "error": str(asm_res.get("error", "Ошибка сборки ASM.")),
            }
        from core.binary_verifier import BinaryVerifier
        try:
            verification = BinaryVerifier.compare_files(original_firmware, reassembled_output)
        except Exception as exc:
            return {
                "success": False,
                "is_verified": False,
                "stage": "verify",
                "error": f"Ошибка побитовой верификации: {exc}",
            }
        return {
            "success": True,
            "is_verified": bool(verification["is_exact_match"]),
            "assembly": asm_res,
            "verification": verification,
        }
