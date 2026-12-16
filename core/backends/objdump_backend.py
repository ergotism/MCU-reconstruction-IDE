"""
Универсальный GNU binutils (`objdump`) бэкенд для ARM Cortex-M, RISC-V, PowerPC и TriCore.

Работает в режиме анализа (read-only disassembly) без запуска системной оболочки, поддерживает
многосегментные Intel HEX, сырые BIN с базовым адресом из профиля МК и
автоматический разбор таблицы векторов ARM Cortex-M (Thumb LSB).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from core.backends._common import (
    CALL_MNEMONICS,
    SUBPROCESS_TIMEOUT_SEC,
    build_generic_asm_result,
    load_firmware_segments,
    parse_cortex_m_vector_table,
    win_creation_flags,
)
from core.backends.base_backend import BaseBackend
from core.mcu_profiles import get_mcu_profile

_OBJDUMP_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{2,8}(?:\s+[0-9a-fA-F]{2,8})*)\s+(\S+)(?:\s+(.*))?$"
)
_HEX_TARGET_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{4,8})\b")


def _find_prefixed_tool(prefix: str, tool: str, search_dirs: List[Path]) -> Optional[Path]:
    exe = f"{prefix}-{tool}.exe" if os.name == "nt" else f"{prefix}-{tool}"
    for d in search_dirs:
        cand = d / exe
        if cand.is_file() and (os.name == "nt" or os.access(cand, os.X_OK)):
            return cand.resolve()
    found = shutil.which(f"{prefix}-{tool}")
    return Path(found).resolve() if found else None


class GenericObjdumpBackend(BaseBackend):
    backend_id = "objdump"
    display_name = "GNU Binutils objdump (ARM / RISC-V / PPC / TriCore)"
    supported_architectures = ("arm", "riscv", "ppc", "tricore")
    supports_assembly = False
    supports_decompile = False

    def __init__(self, search_dirs: Optional[List[Union[str, Path]]] = None):
        self.search_dirs: List[Path] = []
        for d in search_dirs or []:
            if not d:
                continue
            p = Path(d).expanduser()
            if p.is_dir():
                self.search_dirs.append(p.resolve())

    def _find_objdump(self, mcu_type: Optional[str]) -> Tuple[Optional[Path], List[str]]:
        if mcu_type:
            prof = get_mcu_profile(mcu_type) or {}
            prefixes = list(prof.get("objdump_prefixes") or [])
        else:
            prefixes = ["arm-none-eabi", "riscv32-unknown-elf", "powerpc-eabi", "tricore-elf"]

        for pref in prefixes:
            path = _find_prefixed_tool(pref, "objdump", self.search_dirs)
            if path is not None:
                return path, []
        expected = [f"{p}-objdump" for p in prefixes] if prefixes else ["<arch>-objdump"]
        return None, expected

    def check_tools(self, mcu_type: Optional[str] = None) -> tuple[bool, list[str]]:
        if mcu_type:
            prof = get_mcu_profile(mcu_type)
            if not prof:
                return False, [f"unknown MCU profile: {mcu_type}"]
            if not self.supports_mcu(str(prof.get("architecture", ""))):
                return False, [f"architecture {prof.get('architecture')} not handled by GenericObjdumpBackend"]
        tool, missing = self._find_objdump(mcu_type)
        if tool is not None:
            return True, []
        return False, [" или ".join(missing)]

    def disassemble(
        self,
        input_firmware: Union[str, Path],
        output_asm: Optional[Union[str, Path]] = None,
        mcu_type: str = "stm32f103c8",
    ) -> dict[str, Any]:
        prof = get_mcu_profile(mcu_type)
        if not prof:
            raise ValueError(f"Неизвестный профиль МК: {mcu_type}")
        if not self.supports_mcu(str(prof.get("architecture", ""))):
            raise ValueError(f"Бэкенд objdump не поддерживает архитектуру {prof.get('architecture')}.")

        objdump, missing = self._find_objdump(mcu_type)
        if objdump is None:
            raise RuntimeError(
                f"Не найден дизассемблер ({' / '.join(missing)}). "
                "Установите кросс-тулчейн и укажите путь в Настройки → Тулчейн."
            )

        p = Path(input_firmware)
        default_base = int(prof.get("default_base_addr", 0))
        loaded = load_firmware_segments(p, default_base_addr=default_base)
        if not loaded:
            raise ValueError(f"Файл прошивки пуст: {p}")

        arch = str(prof.get("architecture", "unknown"))
        objdump_arch = str(prof.get("objdump_arch") or arch)
        extra_args = [str(a) for a in (prof.get("objdump_extra_args") or [])]

        vtable: Dict[int, str] = {}
        entries: List[Dict[str, Any]] = []
        extra_header: List[str] = []
        if prof.get("cortex_m_vectors"):
            first_start = loaded[0][1]
            first_bytes = loaded[0][2]
            sp, vtable, entries = parse_cortex_m_vector_table(
                first_bytes, first_start, dict(prof.get("vectors") or {})
            )
            if sp is not None:
                extra_header.append(f"; Cortex-M Initial SP: 0x{sp:08X}")

        instructions: List[Tuple[int, str, str, str, str]] = []
        call_targets: Dict[int, List[int]] = {}
        call_mnems = CALL_MNEMONICS.get(arch, frozenset())
        segments_meta: List[Dict[str, Any]] = []

        with tempfile.TemporaryDirectory(prefix="mcu_objdump_") as tmp:
            tmp_p = Path(tmp)
            for idx, (sec_name, start, raw) in enumerate(loaded):
                segments_meta.append({"name": sec_name, "start": start, "end": start + len(raw)})
                seg_file = tmp_p / f"seg_{idx}.bin"
                seg_file.write_bytes(raw)
                cmd = [
                    str(objdump),
                    "-m", objdump_arch,
                    *extra_args,
                    "-D", "-z",
                    "-b", "binary",
                    f"--adjust-vma=0x{start:x}",
                    str(seg_file),
                ]
                try:
                    proc = subprocess.run(
                        cmd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        errors="replace",
                        creationflags=win_creation_flags(),
                        timeout=SUBPROCESS_TIMEOUT_SEC,
                    )
                except subprocess.TimeoutExpired as exc:
                    raise RuntimeError(f"{objdump.name} превысил таймаут ({SUBPROCESS_TIMEOUT_SEC} с).") from exc
                if proc.returncode != 0:
                    raise RuntimeError(f"{objdump.name} вернул ошибку: {proc.stderr.strip()}")

                for line in proc.stdout.splitlines():
                    m = _OBJDUMP_LINE_RE.match(line)
                    if not m:
                        continue
                    addr = int(m.group(1), 16)
                    raw_hex = " ".join(m.group(2).split())
                    mnem = m.group(3).lower()
                    ops_raw = (m.group(4) or "").strip()
                    ops = ops_raw.split(";", 1)[0].strip() if ";" in ops_raw else ops_raw
                    instructions.append((addr, raw_hex, mnem, ops, sec_name))

                    if mnem.split(".", 1)[0] in call_mnems:
                        tm = _HEX_TARGET_RE.search(ops)
                        if tm:
                            tgt = int(tm.group(1), 16)
                            if arch == "arm":
                                tgt &= ~1
                            call_targets.setdefault(tgt, []).append(addr)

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
            "error": (
                "GenericObjdumpBackend работает в режиме только чтения (read-only analysis). "
                "Побитовая обратная сборка доступна для AVR через AVRBackend."
            ),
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
            "note": "Дизассемблирование выполнено в режиме только чтения (обратная сборка не поддерживается).",
        }
