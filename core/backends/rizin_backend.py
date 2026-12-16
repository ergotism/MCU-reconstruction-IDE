"""
Адаптер для Rizin / Radare2 CLI (`rizin` / `r2`).

Рекомендуется для прошивок ЭБУ (Infineon TriCore, PowerPC e200) и сложных
ARM Cortex-M / RISC-V образов, где требуется анализ функций (`aaa`, `aflj`)
и графа вызовов. Запускается строго без системной оболочки, в неинтерактивном режиме
с `-N` (без rc-скриптов), `-e cfg.sandbox=true` и таймаутом.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from core.backends._common import (
    SUBPROCESS_TIMEOUT_SEC,
    build_generic_asm_result,
    format_addr,
    load_firmware_segments,
    parse_cortex_m_vector_table,
    win_creation_flags,
)
from core.backends.base_backend import BaseBackend
from core.mcu_profiles import get_mcu_profile

_MAX_DISASM_INSNS = 25_000


def _find_rizin_binary(custom_path: Optional[Union[str, Path]] = None) -> Optional[Path]:
    if custom_path:
        p = Path(custom_path).expanduser()
        if p.is_file() and (os.name == "nt" or os.access(p, os.X_OK)):
            return p.resolve()
        if p.is_dir():
            for name in ("rizin", "rizin.exe", "r2", "r2.exe"):
                cand = p / name
                if cand.is_file() and (os.name == "nt" or os.access(cand, os.X_OK)):
                    return cand.resolve()
    for name in ("rizin", "r2"):
        found = shutil.which(name)
        if found:
            return Path(found).resolve()
    return None


class RizinBackend(BaseBackend):
    backend_id = "rizin"
    display_name = "Rizin / Radare2 (TriCore / PPC / ARM / RISC-V / AVR)"
    supported_architectures = ("avr", "arm", "riscv", "ppc", "tricore")
    supports_assembly = False
    supports_decompile = False

    def __init__(self, custom_rizin_path: Optional[Union[str, Path]] = None):
        self.custom_rizin_path = custom_rizin_path

    def check_tools(self, mcu_type: Optional[str] = None) -> tuple[bool, list[str]]:
        if mcu_type:
            prof = get_mcu_profile(mcu_type)
            if not prof:
                return False, [f"unknown MCU profile: {mcu_type}"]
            if not self.supports_mcu(str(prof.get("architecture", ""))):
                return False, [f"architecture {prof.get('architecture')} not supported"]
        if _find_rizin_binary(self.custom_rizin_path) is not None:
            return True, []
        return False, ["rizin (или radare2 r2)"]

    def _run_rizin_cmd(
        self,
        exe: Path,
        bin_file: Path,
        *,
        arch: str,
        bits: int,
        base_addr: int,
        big_endian: bool,
        cpu: Optional[str],
        commands: str,
    ) -> str:
        cmd = [
            str(exe),
            "-N",
            "-q",
            "-e", "scr.interactive=false",
            "-e", "scr.color=0",
            "-e", "cfg.sandbox=true",
            "-e", f"cfg.bigendian={'true' if big_endian else 'false'}",
            "-a", arch,
            "-b", str(bits),
            "-m", f"0x{base_addr:x}",
        ]
        if cpu:
            cmd.extend(["-e", f"asm.cpu={cpu}"])
        cmd.extend(["-c", commands, str(bin_file)])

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
            raise RuntimeError(f"{exe.name} превысил таймаут ({SUBPROCESS_TIMEOUT_SEC} с).") from exc
        if proc.returncode != 0:
            raise RuntimeError(f"{exe.name} вернул ошибку: {proc.stderr.strip()}")
        return proc.stdout

    def disassemble(
        self,
        input_firmware: Union[str, Path],
        output_asm: Optional[Union[str, Path]] = None,
        mcu_type: str = "tc1796_ecu",
    ) -> dict[str, Any]:
        exe = _find_rizin_binary(self.custom_rizin_path)
        if exe is None:
            raise RuntimeError(
                "Утилита rizin (или r2) не найдена. Установите Rizin и укажите путь в Настройки → Тулчейн."
            )
        prof = get_mcu_profile(mcu_type)
        if not prof:
            raise ValueError(f"Неизвестный профиль МК: {mcu_type}")

        rz_arch, rz_bits = prof.get("rizin_arch", (prof.get("architecture", "arm"), 32))
        rz_cpu = prof.get("rizin_cpu")
        big_endian = prof.get("endianness") == "big"
        addr_bits = int(prof.get("address_bits", 32))

        p = Path(input_firmware)
        loaded = load_firmware_segments(p, default_base_addr=int(prof.get("default_base_addr", 0)))
        if not loaded:
            raise ValueError(f"Файл прошивки пуст: {p}")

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
        segments_meta: List[Dict[str, Any]] = []
        discovered_funcs: List[Dict[str, Any]] = []
        call_targets: Dict[int, List[int]] = {}
        marker = "__MCU_IDE_SPLIT__"

        with tempfile.TemporaryDirectory(prefix="mcu_rizin_") as tmp:
            tmp_p = Path(tmp)
            for idx, (sec_name, start, raw) in enumerate(loaded):
                segments_meta.append({"name": sec_name, "start": start, "end": start + len(raw)})
                seg_file = tmp_p / f"seg_{idx}.bin"
                seg_file.write_bytes(raw)
                est_insns = min(_MAX_DISASM_INSNS, max(16, len(raw) // 2 + 16))
                commands = f"aa; aflj; ?e {marker}; pDj {len(raw)} @ 0x{start:x}" if len(raw) <= 65536 else f"aa; aflj; ?e {marker}; pdj {est_insns} @ 0x{start:x}"
                out = self._run_rizin_cmd(
                    exe,
                    seg_file,
                    arch=str(rz_arch),
                    bits=int(rz_bits),
                    base_addr=start,
                    big_endian=big_endian,
                    cpu=str(rz_cpu) if rz_cpu else None,
                    commands=commands,
                )
                part_fn, _, part_dis = out.partition(marker)
                try:
                    fn_json = json.loads(part_fn.strip() or "[]")
                    if isinstance(fn_json, list):
                        for item in fn_json:
                            if isinstance(item, dict) and "offset" in item:
                                faddr = int(item["offset"])
                                fname = str(item.get("name") or f"sub_{faddr:x}").replace(".", "_")
                                discovered_funcs.append({
                                    "name": fname,
                                    "address": faddr,
                                    "address_hex": format_addr(faddr, addr_bits),
                                    "callers": [],
                                    "callees": [],
                                    "size": int(item.get("size", 0)) or None,
                                })
                                call_targets.setdefault(faddr, [])
                except json.JSONDecodeError:
                    pass

                try:
                    dis_json = json.loads(part_dis.strip() or "[]")
                    if isinstance(dis_json, list):
                        for insn in dis_json:
                            if not isinstance(insn, dict) or "offset" not in insn:
                                continue
                            iaddr = int(insn["offset"])
                            if iaddr < start or iaddr >= start + len(raw):
                                continue
                            raw_hex_str = str(insn.get("bytes") or "")
                            spaced_hex = " ".join(raw_hex_str[i : i + 2] for i in range(0, len(raw_hex_str), 2))
                            opcode = str(insn.get("disasm") or insn.get("opcode") or "invalid").strip()
                            parts = opcode.split(None, 1)
                            mnem = parts[0] if parts else "invalid"
                            ops = parts[1] if len(parts) > 1 else ""
                            instructions.append((iaddr, spaced_hex, mnem, ops, sec_name))
                            if insn.get("type") == "call" and "jump" in insn:
                                call_targets.setdefault(int(insn["jump"]), []).append(iaddr)
                except json.JSONDecodeError:
                    pass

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
        # Сохраняем имена функций, найденные Rizin (если не конфликтуют с entry_points)
        if discovered_funcs:
            known_addrs = {int(f["address"]) for f in result["functions"]}
            entry_addrs = {int(e["address"]) for e in result["entry_points"]}
            for df in discovered_funcs:
                if int(df["address"]) not in known_addrs and int(df["address"]) not in entry_addrs:
                    result["functions"].append(df)
            result["stats"]["functions_found"] = len(result["functions"])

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
        mcu_type: str = "tc1796_ecu",
        segments: Optional[List[dict]] = None,
    ) -> dict[str, Any]:
        return {
            "success": False,
            "output_path": None,
            "error": "RizinBackend работает в режиме анализа (read-only). Обратная сборка не поддерживается.",
        }

    def round_trip_verify(
        self,
        original_firmware: Union[str, Path],
        asm_output: Union[str, Path],
        reassembled_output: Union[str, Path],
        mcu_type: str = "tc1796_ecu",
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
            "note": "Дизассемблирование выполнено через Rizin (только чтение, без обратной сборки).",
        }
