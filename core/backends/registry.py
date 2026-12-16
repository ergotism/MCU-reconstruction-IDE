"""
Центральный реестр и фабрика бэкендов дизассемблирования (`BackendRegistry`).

Автоматически подбирает лучший доступный бэкенд под выбранный профиль МК/ЭБУ
(с учётом `preferred_backends` из `MCU_PROFILES` и явного предпочтения пользователя).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from core.backends.avr_backend import AVRBackend
from core.backends.base_backend import BaseBackend
from core.backends.capstone_backend import CapstoneBackend
from core.backends.ghidra_backend import GhidraHeadlessBackend
from core.backends.objdump_backend import GenericObjdumpBackend
from core.backends.rizin_backend import RizinBackend
from core.mcu_profiles import get_mcu_profile
from core.toolchain_finder import ToolchainPaths

BackendFactory = Callable[..., BaseBackend]


class BackendRegistry:
    """Реестр доступных бэкендов (AVR, GNU objdump, Capstone, Rizin, Ghidra)."""

    def __init__(self) -> None:
        self._factories: Dict[str, BackendFactory] = {}

    def register(self, backend_id: str, factory: BackendFactory) -> None:
        self._factories[backend_id.strip().lower()] = factory

    def list_ids(self) -> List[str]:
        return list(self._factories.keys())

    def create(
        self,
        backend_id: str,
        *,
        toolchain: Optional[ToolchainPaths] = None,
        extra_paths: Optional[Dict[str, Optional[Union[str, Path]]]] = None,
    ) -> BaseBackend:
        key = backend_id.strip().lower()
        factory = self._factories.get(key)
        if factory is None:
            raise KeyError(f"Неизвестный бэкенд: {backend_id!r}. Доступны: {', '.join(self._factories)}")
        return factory(toolchain=toolchain, extra_paths=extra_paths or {})

    def select_for_mcu(
        self,
        mcu_type: str,
        *,
        preferred: str = "auto",
        toolchain: Optional[ToolchainPaths] = None,
        extra_paths: Optional[Dict[str, Optional[Union[str, Path]]]] = None,
    ) -> Tuple[BaseBackend, bool, List[str]]:
        """
        Выбирает бэкенд для `mcu_type`.
        Возвращает `(backend_instance, tools_ready, missing_tools)`.
        Если ни один из кандидатов не готов, возвращает первый совместимый
        с понятным списком отсутствующих инструментов.
        """
        prof = get_mcu_profile(mcu_type)
        if not prof:
            raise ValueError(f"Неизвестный профиль МК: {mcu_type}")
        arch = str(prof.get("architecture", "unknown"))

        pref = (preferred or "auto").strip().lower()
        if pref and pref != "auto":
            backend = self.create(pref, toolchain=toolchain, extra_paths=extra_paths)
            ok, missing = backend.check_tools(mcu_type=mcu_type)
            return backend, ok, missing

        candidates = list(prof.get("preferred_backends") or [])
        for bid in self._factories:
            if bid not in candidates:
                candidates.append(bid)

        first_compatible: Optional[Tuple[BaseBackend, List[str]]] = None
        for bid in candidates:
            if bid not in self._factories:
                continue
            backend = self.create(bid, toolchain=toolchain, extra_paths=extra_paths)
            if not backend.supports_mcu(arch):
                continue
            ok, missing = backend.check_tools(mcu_type=mcu_type)
            if ok:
                return backend, True, []
            if first_compatible is None:
                first_compatible = (backend, missing)

        if first_compatible is not None:
            return first_compatible[0], False, first_compatible[1]
        raise RuntimeError(f"Не зарегистрировано ни одного бэкенда для архитектуры {arch!r}.")

    def probe_all(
        self,
        mcu_type: Optional[str] = None,
        *,
        toolchain: Optional[ToolchainPaths] = None,
        extra_paths: Optional[Dict[str, Optional[Union[str, Path]]]] = None,
    ) -> List[Dict[str, Any]]:
        """Возвращает диагностическую сводку по всем зарегистрированным бэкендам."""
        prof = get_mcu_profile(mcu_type) if mcu_type else None
        arch = str(prof.get("architecture", "")) if prof else ""
        rows: List[Dict[str, Any]] = []
        for bid in self._factories:
            b = self.create(bid, toolchain=toolchain, extra_paths=extra_paths)
            compatible = True if not arch else b.supports_mcu(arch)
            ok, missing = b.check_tools(mcu_type=mcu_type) if compatible else (False, ["несовместимая архитектура"])
            rows.append({
                "id": bid,
                "display_name": b.display_name,
                "compatible": compatible,
                "available": ok,
                "missing": missing,
                "capabilities": b.capabilities(),
            })
        return rows


def build_default_backend_registry() -> BackendRegistry:
    reg = BackendRegistry()
    reg.register("avr", lambda toolchain=None, extra_paths=None: AVRBackend(toolchain=toolchain))
    reg.register(
        "objdump",
        lambda toolchain=None, extra_paths=None: GenericObjdumpBackend(
            search_dirs=[
                (extra_paths or {}).get("custom_arm_toolchain_dir"),
                (extra_paths or {}).get("custom_toolchain_dir"),
            ]
        ),
    )
    reg.register("capstone", lambda toolchain=None, extra_paths=None: CapstoneBackend())
    reg.register(
        "rizin",
        lambda toolchain=None, extra_paths=None: RizinBackend(
            custom_rizin_path=(extra_paths or {}).get("custom_rizin_path")
            or (toolchain.rizin if toolchain and hasattr(toolchain, "rizin") else None)
        ),
    )
    reg.register(
        "ghidra",
        lambda toolchain=None, extra_paths=None: GhidraHeadlessBackend(
            custom_ghidra_dir=(extra_paths or {}).get("custom_ghidra_dir")
            or (toolchain.analyze_headless if toolchain and hasattr(toolchain, "analyze_headless") else None)
        ),
    )
    return reg


default_backend_registry = build_default_backend_registry()
