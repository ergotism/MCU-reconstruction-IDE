"""
Опциональный in-process бэкенд на базе библиотеки Capstone (`pip install capstone`).

Не требует внешних CLI-утилит и подходит для быстрого read-only дизассемблирования
ARM Cortex-M (Thumb), RISC-V, PowerPC (включая big-endian ЭБУ), TriCore и AVR.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

try:
    import capstone  # type: ignore[import-not-found]
    HAS_CAPSTONE = True
except ImportError:
    capstone = None
    HAS_CAPSTONE = False

from core.backends._common import (
    CALL_MNEMONICS,
    build_generic_asm_result,
    load_firmware_segments,
    parse_cortex_m_vector_table,
)
from core.backends.base_backend import BaseBackend
from core.mcu_profiles import get_mcu_profile

_HEX_TARGET_RE = re.compile(r"0x([0-9a-fA-F]+)")


def _resolve_capstone_arch_mode(prof: Dict[str, Any]) -> Tuple[int, int]:
    assert capstone is not None
    spec = prof.get("capstone_spec")
    arch_name = str(prof.get("architecture", "")).lower()

    if spec == ("arm", "thumb") or arch_name == "arm":
        mode = capstone.CS_MODE_THUMB | getattr(capstone, "CS_MODE_MCLASS", 0)
        return capstone.CS_ARCH_ARM, mode
    if spec == ("riscv", "riscv32") or arch_name == "riscv":
        arch_id = getattr(capstone, "CS_ARCH_RISCV", None)
        mode = getattr(capstone, "CS_MODE_RISCV32", 0) | getattr(capstone, "CS_MODE_RISCVC", 0)
        if arch_id is None:
            raise RuntimeError("Установленная версия Capstone не поддерживает RISC-V.")
        return arch_id, mode
    if spec == ("ppc", "ppc32_be") or arch_name == "ppc":
        endian = capstone.CS_MODE_BIG_ENDIAN if prof.get("endianness") == "big" else capstone.CS_MODE_LITTLE_ENDIAN
        return capstone.CS_ARCH_PPC, capstone.CS_MODE_32 | endian
    if arch_name == "tricore":
        arch_id = getattr(capstone, "CS_ARCH_TRICORE", None)
        if arch_id is None:
            raise RuntimeError("Установленная версия Capstone не поддерживает TriCore (требуется Capstone >= 5.0).")
        mode = getattr(capstone, "CS_MODE_TRICORE_130", 0)
        return arch_id, mode
    if arch_name == "avr":
        arch_id = getattr(capstone, "CS_ARCH_AVR", None)
        if arch_id is None:
            raise RuntimeError("Установленная версия Capstone не поддерживает AVR.")
        return arch_id, 0
    raise ValueError(f"Архитектура {arch_name!r} не поддерживается CapstoneBackend.")


class CapstoneBackend(BaseBackend):
    backend_id = "capstone"
    display_name = "Capstone Disassembler (in-process, optional)"
    supported_architectures = ("arm", "riscv", "ppc", "tricore", "avr")
    supports_assembly = False
    supports_decompile = False

    def check_tools(self, mcu_type: Optional[str] = None) -> tuple[bool, list[str]]:
        if not HAS_CAPSTONE or capstone is None:
            return False, ["capstone (pip install capstone)"]
        if mcu_type:
            prof = get_mcu_profile(mcu_type)
            if not prof:
                return False, [f"unknown MCU profile: {mcu_type}"]
            try:
                _resolve_capstone_arch_mode(prof)
            except Exception as exc:
                return False, [str(exc)]
        return True, []

    def disassemble(
        self,
        input_firmware: Union[str, Path],
        output_asm: Optional[Union[str, Path]] = None,
        mcu_type: str = "stm32f103c8",
    ) -> dict[str, Any]:
        if not HAS_CAPSTONE or capstone is None:
            raise RuntimeError("Библиотека capstone не установлена. Выполните: pip install capstone")
        prof = get_mcu_profile(mcu_type)
        if not prof:
            raise ValueError(f"Неизвестный профиль МК: {mcu_type}")

        cs_arch, cs_mode = _resolve_capstone_arch_mode(prof)
        md = capstone.Cs(cs_arch, cs_mode)
        if hasattr(md, "skipdata"):
            md.skipdata = True

        p = Path(input_firmware)
        loaded = load_firmware_segments(p, default_base_addr=int(prof.get("default_base_addr", 0)))
        if not loaded:
            raise ValueError(f"Файл прошивки пуст: {p}")

        arch = str(prof.get("architecture", "unknown"))
        vtable: Dict[int, str] = {}
        entries: List[Dict[str, Any]] = []
        extra_header: List[str] = []
        if prof.get("cortex_m_vectors"):
            sp, vtable, entries = parse_cortex_m_vector_table(
                loaded[0][2], loaded[0][1], dict(prof.get("vectors") or {})
            )
            if sp is not None:
                extra_header.append(f"; Cortex-M Initial SP: 0x{sp:08X}")

        instructions: List[Tuple[int, str, str, str, str]] = []
        call_targets: Dict[int, List[int]] = {}
        call_mnems = CALL_MNEMONICS.get(arch, frozenset())
        segments_meta: List[Dict[str, Any]] = []

        for sec_name, start, raw in loaded:
            segments_meta.append({"name": sec_name, "start": start, "end": start + len(raw)})
            for insn in md.disasm(raw, start):
                mnem = str(insn.mnemonic).lower()
                ops = str(insn.op_str).strip()
                raw_hex = bytes(insn.bytes).hex(" ")
                instructions.append((int(insn.address), raw_hex, mnem, ops, sec_name))
                if mnem.split(".", 1)[0] in call_mnems:
                    tm = _HEX_TARGET_RE.search(ops)
                    if tm:
                        tgt = int(tm.group(1), 16)
                        if arch == "arm":
                            tgt &= ~1
                        call_targets.setdefault(tgt, []).append(int(insn.address))

        result = build_generic_asm_result(
            backend_id=self.backend_id,
            source_name=p.name,
            mcu_type=mcu_type,
            profile=prof,
            segments=segments_meta,
            instructions=instructions,
            call_targets=call_targets,
            entry_points=entries,
            vector_table=vtable,
            read_only=True,
            extra_header=extra_header,
        )
        if output_asm is not None:
            out_p = Path(output_asm)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(result["asm_text"], encoding="utf-8")
            result["asm_path"] = out_p
        return result

    def assemble(
        self,
        asm_path: Union[str, Path],
        output_path: Union[str, Path],
        mcu_type: str = "stm32f103c8",
        segments: Optional[List[dict]] = None,
    ) -> dict[str, Any]:
        return {
            "success": False,
            "output_path": None,
            "error": "CapstoneBackend поддерживает только дизассемблирование (read-only).",
        }

    def round_trip_verify(
        self,
        original_firmware: Union[str, Path],
        asm_output: Union[str, Path],
        reassembled_output: Union[str, Path],
        mcu_type: str = "stm32f103c8",
    ) -> dict[str, Any]:
        try:
            disasm = self.disassemble(original_firmware, output_asm=asm_output, mcu_type=mcu_type)
        except Exception as exc:
            return {"success": False, "is_verified": False, "read_only": True, "error": str(exc)}
        return {
            "success": True,
            "is_verified": False,
            "read_only": True,
            "disassembly": disasm,
            "verification": None,
            "note": "Дизассемблирование выполнено через Capstone (только чтение, без обратной сборки).",
        }
