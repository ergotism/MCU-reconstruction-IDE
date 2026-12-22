"""
Адаптер для Ghidra Headless (`analyzeHeadless`).

Поддерживает глубокий анализ и экспорт функций/листинга для ARM Cortex-M,
RISC-V, TriCore (Bosch MED17/EDC17), PowerPC (MED9) и AVR при наличии
установленной Ghidra (`GHIDRA_INSTALL_DIR` или `custom_ghidra_dir` в настройках).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from core.backends._common import (
    build_generic_asm_result,
    format_addr,
    load_firmware_segments,
    win_creation_flags,
)
from core.backends.base_backend import BaseBackend
from core.mcu_profiles import get_mcu_profile

_GHIDRA_TIMEOUT_SEC = 240

# Минимальный Jython post-script для экспорта функций и инструкций в JSON
_GHIDRA_EXPORT_SCRIPT = """# Export functions and disassembly to JSON (MCU Reconstruction IDE)
import json
args = getScriptArgs()
out_path = args[0]
fm = currentProgram.getFunctionManager()
listing = currentProgram.getListing()
funcs = []
for fn in fm.getFunctions(True):
    entry = int(fn.getEntryPoint().getOffset())
    callers = [hex(int(c.getEntryPoint().getOffset())) for c in fn.getCallingFunctions(monitor)]
    callees = [c.getName() for c in fn.getCalledFunctions(monitor)]
    funcs.append({"name": fn.getName(), "address": entry, "callers": callers, "callees": callees})

insns = []
it = listing.getInstructions(True)
count = 0
while it.hasNext() and count < 40000:
    ins = it.next()
    addr = int(ins.getAddress().getOffset())
    raw = " ".join("%02x" % (b & 0xff) for b in ins.getBytes())
    insns.append([addr, raw, ins.getMnemonicString(), str(ins).replace(ins.getMnemonicString(), "", 1).strip()])
    count += 1

with open(out_path, "w") as f:
    json.dump({"functions": funcs, "instructions": insns}, f)
"""


def find_analyze_headless(custom_ghidra_dir: Optional[Union[str, Path]] = None) -> Optional[Path]:
    exe_names = ("analyzeHeadless.bat", "analyzeHeadless") if os.name == "nt" else ("analyzeHeadless", "analyzeHeadless.bat")
    candidates: List[Path] = []
    for raw in (custom_ghidra_dir, os.environ.get("GHIDRA_INSTALL_DIR")):
        if not raw:
            continue
        p = Path(raw).expanduser()
        if p.is_file():
            candidates.append(p)
        elif p.is_dir():
            for name in exe_names:
                candidates.append(p / "support" / name)
                candidates.append(p / name)
    for c in candidates:
        if c.is_file() and (os.name == "nt" or os.access(c, os.X_OK)):
            return c.resolve()
    for name in exe_names:
        found = shutil.which(name)
        if found:
            return Path(found).resolve()
    return None


class GhidraHeadlessBackend(BaseBackend):
    backend_id = "ghidra"
    display_name = "Ghidra Headless (TriCore / PPC / ARM / RISC-V / AVR)"
    supported_architectures = ("avr", "arm", "riscv", "ppc", "tricore")
    supports_assembly = False
    supports_decompile = True

    def __init__(self, custom_ghidra_dir: Optional[Union[str, Path]] = None):
        self.custom_ghidra_dir = custom_ghidra_dir

    def check_tools(self, mcu_type: Optional[str] = None) -> tuple[bool, list[str]]:
        if mcu_type:
            prof = get_mcu_profile(mcu_type)
            if not prof:
                return False, [f"unknown MCU profile: {mcu_type}"]
            if not prof.get("ghidra_lang"):
                return False, [f"Ghidra processor ID not configured for {mcu_type}"]
        if find_analyze_headless(self.custom_ghidra_dir) is not None:
            return True, []
        return False, ["analyzeHeadless (Ghidra; задайте GHIDRA_INSTALL_DIR или путь в настройках)"]

    def disassemble(
        self,
        input_firmware: Union[str, Path],
        output_asm: Optional[Union[str, Path]] = None,
        mcu_type: str = "tc1796_ecu",
    ) -> dict[str, Any]:
        headless = find_analyze_headless(self.custom_ghidra_dir)
        if headless is None:
            raise RuntimeError(
                "Ghidra analyzeHeadless не найдена. Укажите каталог Ghidra в Настройки → Тулчейн "
                "или переменную окружения GHIDRA_INSTALL_DIR."
            )
        prof = get_mcu_profile(mcu_type)
        if not prof:
            raise ValueError(f"Неизвестный профиль МК: {mcu_type}")
        ghidra_lang = str(prof.get("ghidra_lang") or "")
        if not ghidra_lang:
            raise ValueError(f"Для профиля {mcu_type} не указан ghidra_lang.")

        p = Path(input_firmware)
        loaded = load_firmware_segments(p, default_base_addr=int(prof.get("default_base_addr", 0)))
        if not loaded:
            raise ValueError(f"Файл прошивки пуст: {p}")

        base_addr = loaded[0][1]
        segments_meta = [{"name": n, "start": s, "end": s + len(r)} for n, s, r in loaded]
        addr_bits = int(prof.get("address_bits", 32))

        with tempfile.TemporaryDirectory(prefix="mcu_ghidra_") as tmp:
            tmp_p = Path(tmp)
            proj_dir = tmp_p / "proj"
            proj_dir.mkdir()
            script_dir = tmp_p / "scripts"
            script_dir.mkdir()
            (script_dir / "ExportMcuIde.py").write_text(_GHIDRA_EXPORT_SCRIPT, encoding="utf-8")
            export_json = tmp_p / "export.json"

            # На Windows analyzeHeadless — это .bat, и cmd.exe разбирает метасимволы
            # (`&`, `^`, `%`) в аргументах. Поэтому передаём копию с нейтральным
            # именем, а не путь пользователя.
            suffix = p.suffix.lower() if re.fullmatch(r"\.[a-z0-9]{1,5}", p.suffix.lower()) else ".bin"
            safe_input = tmp_p / f"firmware{suffix}"
            shutil.copyfile(p, safe_input)

            # .hex поддерживается IntelHexLoader, .bin — BinaryLoader
            cmd = [
                str(headless),
                str(proj_dir),
                "McuTmp",
                "-import", str(safe_input),
                "-processor", ghidra_lang,
                "-readOnly",
                "-deleteProject",
                "-scriptPath", str(script_dir),
                "-postScript", "ExportMcuIde.py", str(export_json),
            ]
            if suffix == ".bin":
                cmd.extend(["-loader", "BinaryLoader", "-loader-baseAddr", f"0x{base_addr:x}"])

            try:
                proc = subprocess.run(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    errors="replace",
                    creationflags=win_creation_flags(),
                    timeout=_GHIDRA_TIMEOUT_SEC,
                )
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(f"Ghidra Headless превысил таймаут ({_GHIDRA_TIMEOUT_SEC} с).") from exc

            if proc.returncode != 0 or not export_json.is_file():
                detail = (proc.stderr or proc.stdout).strip()[-600:]
                raise RuntimeError(f"Ошибка Ghidra Headless (rc={proc.returncode}): {detail}")

            data = json.loads(export_json.read_text(encoding="utf-8"))

        instructions: List[Tuple[int, str, str, str, str]] = [
            (int(i[0]), str(i[1]), str(i[2]), str(i[3]), ".text")
            for i in (data.get("instructions") or [])
            if isinstance(i, list) and len(i) >= 4
        ]
        entries: List[Dict[str, Any]] = []
        call_targets: Dict[int, List[int]] = {}
        gh_funcs: List[Dict[str, Any]] = []
        for fn in data.get("functions") or []:
            if not isinstance(fn, dict) or "address" not in fn:
                continue
            faddr = int(fn["address"])
            fname = str(fn.get("name") or f"sub_{faddr:x}")
            gh_funcs.append({
                "name": fname,
                "address": faddr,
                "address_hex": format_addr(faddr, addr_bits),
                "callers": [str(c) for c in (fn.get("callers") or [])],
                "callees": [str(c) for c in (fn.get("callees") or [])],
            })
            call_targets.setdefault(faddr, [])

        result = build_generic_asm_result(
            backend_id=self.backend_id,
            source_name=p.name,
            mcu_type=mcu_type,
            profile=prof,
            segments=segments_meta,
            instructions=instructions,
            call_targets=call_targets,
            entry_points=entries,
            read_only=True,
        )
        if gh_funcs:
            result["functions"] = gh_funcs
            result["stats"]["functions_found"] = len(gh_funcs)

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
            "error": "GhidraHeadlessBackend работает в режиме анализа (read-only).",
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
            "note": "Дизассемблирование выполнено через Ghidra Headless (только чтение).",
        }
