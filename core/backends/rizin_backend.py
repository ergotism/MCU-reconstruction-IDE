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
from core.config_manager import get_default_tools_dir
from core.mcu_profiles import get_mcu_profile

_MAX_DISASM_INSNS = 25_000


def _is_radare2(exe: Path) -> bool:
    return exe.stem.lower() in ("r2", "radare2")


def _rz_dialect(exe: Path) -> Dict[str, str]:
    """Возвращает имена команд с учётом разницы синтаксиса Rizin 0.9+ и Radare2."""
    if _is_radare2(exe):
        return {"echo": "?e", "xrefs": "axj", "vars": "afvj", "cfg": "agfj"}
    return {"echo": "echo", "xrefs": "axlj", "vars": "afvlj", "cfg": "agf json"}


def _analysis_cmds(level: str) -> List[str]:
    """Для сырых прошивок без ELF-символов `aa` дополняем `aac` (анализ вызовов)."""
    return ["aa", "aac"] if level == "aa" else [level]


def _rz_env(sleigh_dir: Optional[Path] = None) -> Dict[str, str]:
    env = dict(os.environ)
    env["RZ_LOGCOLORS"] = "0"
    env["NO_COLOR"] = "1"
    if sleigh_dir is not None:
        env["SLEIGHHOME"] = str(sleigh_dir)
    return env


def _safe_json_loads(text: str) -> Any:
    s = (text or "").strip()
    if not s:
        return None
    try:
        return json.loads(s)
    except json.JSONDecodeError:
        # Иногда rizin печатает служебную строку до/после JSON — ищем первый `[` или `{`
        for ch, end_ch in (("[", "]"), ("{", "}")):
            i = s.find(ch)
            j = s.rfind(end_ch)
            if i != -1 and j > i:
                try:
                    return json.loads(s[i : j + 1])
                except json.JSONDecodeError:
                    pass
    return None


def _parse_tagged_rz_output(
    text: str,
    m_var: str,
    m_pdg: str,
    all_vars: Dict[int, Any],
    decompiled: Dict[int, str],
) -> None:
    cur_kind = ""
    cur_addr = -1
    buf: List[str] = []

    def _flush() -> None:
        if cur_addr < 0 or not cur_kind:
            return
        payload = "\n".join(buf).strip()
        if cur_kind == "var":
            parsed = _safe_json_loads(payload)
            if parsed is not None:
                all_vars[cur_addr] = parsed
        elif cur_kind == "pdg" and payload and "Ghidra Decompiler Error:" not in payload:
            decompiled[cur_addr] = payload

    for line in (text or "").splitlines():
        s = line.strip()
        if s.startswith(m_var):
            _flush()
            cur_kind = "var"
            try:
                cur_addr = int(s[len(m_var) :])
            except ValueError:
                cur_addr = -1
            buf = []
        elif s.startswith(m_pdg):
            _flush()
            cur_kind = "pdg"
            try:
                cur_addr = int(s[len(m_pdg) :])
            except ValueError:
                cur_addr = -1
            buf = []
        else:
            buf.append(line)
    _flush()


def _iter_rizin_candidates(base_dir: Path) -> List[Path]:
    """Ищет исполняемые файлы rizin / r2 в каталоге, bin/ и вложенных папках Cutter-*/rizin-*."""
    names = ("rizin.exe", "rizin", "r2.exe", "r2") if os.name == "nt" else ("rizin", "r2", "rizin.exe", "r2.exe")
    out: List[Path] = []
    if not base_dir.is_dir():
        return out
    for sub in (base_dir, base_dir / "bin"):
        for nm in names:
            out.append(sub / nm)
    try:
        for child in sorted(base_dir.iterdir()):
            if child.is_dir() and child.name.lower().startswith(("rizin", "cutter")):
                for sub in (child, child / "bin"):
                    for nm in names:
                        out.append(sub / nm)
    except OSError:
        pass
    return out


def _find_rizin_binary(custom_path: Optional[Union[str, Path]] = None) -> Optional[Path]:
    if custom_path:
        p = Path(custom_path).expanduser()
        if p.is_file() and (os.name == "nt" or os.access(p, os.X_OK)):
            return p.resolve()
        for cand in _iter_rizin_candidates(p):
            if cand.is_file() and (os.name == "nt" or os.access(cand, os.X_OK)):
                return cand.resolve()
    for name in ("rizin", "r2"):
        found = shutil.which(name)
        if found:
            return Path(found).resolve()
    # Локально скачанные утилиты (tools/install_rizin.py)
    repo_root = Path(__file__).resolve().parent.parent.parent
    for base in (get_default_tools_dir() / "rizin", repo_root / "tools" / "rizin"):
        for cand in _iter_rizin_candidates(base):
            if cand.is_file() and (os.name == "nt" or os.access(cand, os.X_OK)):
                return cand.resolve()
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

    def get_version_info(self) -> Dict[str, Any]:
        """Возвращает сведения о найденном Rizin и наличии плагина rz-ghidra."""
        exe = _find_rizin_binary(self.custom_rizin_path)
        if exe is None:
            return {"installed": False, "path": None, "version": "", "has_ghidra": False}
        version = ""
        has_ghidra = False
        try:
            pv = subprocess.run(
                [str(exe), "-v"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                creationflags=win_creation_flags(),
                timeout=8,
                env=_rz_env(),
            )
            txt = (pv.stdout or pv.stderr or "").strip()
            version = next((ln.strip() for ln in txt.splitlines() if ln.strip()), "")[:120]
        except Exception:
            pass
        try:
            # Проверяем список core-плагинов (Lc).
            # Важно: используем '--' (не открывать файл), а НЕ '-' (slurp stdin, на Windows зависает на 10 с).
            pl = subprocess.run(
                [str(exe), "-N", "-q", "-e", "scr.interactive=false", "-e", "scr.color=0", "-c", "Lc", "--"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                creationflags=win_creation_flags(),
                timeout=10,
                env=_rz_env(),
            )
            has_ghidra = "ghidra" in (pl.stdout or "").lower()
        except Exception:
            pass
        if not has_ghidra:
            # Дополнительная проверка наличия core_ghidra.dll/.so рядом с rizin.exe
            root_dir = exe.parent.parent if exe.parent.name.lower() == "bin" else exe.parent
            for pat in ("core_ghidra.dll", "core_ghidra.so", "core_ghidra.dylib"):
                if any(root_dir.glob(f"lib/**/plugins/{pat}")):
                    has_ghidra = True
                    break
        return {"installed": True, "path": str(exe), "version": version, "has_ghidra": has_ghidra}

    def decompile_function(
        self,
        input_firmware: Union[str, Path],
        address: int,
        mcu_type: str = "atmega328p",
    ) -> Dict[str, Any]:
        """Декомпилирует функцию по адресу через Rizin + плагин rz-ghidra (`pdg`)."""
        info = self.get_version_info()
        if not info["installed"]:
            return {
                "success": False,
                "error": "Rizin не найден. Установите его через Настройки → Тулчейн или `python tools/install_rizin.py`.",
            }
        if not info["has_ghidra"]:
            return {
                "success": False,
                "error": "Плагин rz-ghidra не найден в установленном Rizin. Установите сборку с --with-ghidra.",
            }
        prof = get_mcu_profile(mcu_type)
        if not prof:
            return {"success": False, "error": f"Неизвестный профиль МК: {mcu_type}"}

        rz_arch, rz_bits = prof.get("rizin_arch", (prof.get("architecture", "arm"), 32))
        rz_cpu = prof.get("rizin_cpu")
        big_endian = prof.get("endianness") == "big"
        loaded = load_firmware_segments(Path(input_firmware), default_base_addr=int(prof.get("default_base_addr", 0)))
        if not loaded:
            return {"success": False, "error": "Файл прошивки пуст."}

        target_addr = max(0, int(address))
        # Выбираем сегмент, содержащий адрес (или первый)
        chosen = loaded[0]
        for seg in loaded:
            if seg[1] <= target_addr < seg[1] + len(seg[2]):
                chosen = seg
                break

        stderr_buf: List[str] = []
        with tempfile.TemporaryDirectory(prefix="rz_decomp_") as td:
            bin_file = Path(td) / "seg.bin"
            bin_file.write_bytes(chosen[2])
            try:
                out = self._run_rizin_cmd(
                    Path(info["path"]),
                    bin_file,
                    arch=rz_arch,
                    bits=int(rz_bits),
                    base_addr=int(chosen[1]),
                    big_endian=big_endian,
                    cpu=rz_cpu,
                    commands=f"aa; aac; s 0x{target_addr:x}; af; pdg",
                    with_sleigh=True,
                    stderr_out=stderr_buf,
                )
            except Exception as exc:
                return {"success": False, "error": str(exc)}

        code = (out or "").strip()
        err_text = "\n".join(stderr_buf).strip()
        # В Rizin 0.9+ `Ghidra Decompiler Error:` печатается в stderr (при rc=0 и пустом stdout)
        gh_err = next(
            (ln.strip() for ln in (code + "\n" + err_text).splitlines() if "Ghidra Decompiler Error:" in ln),
            "",
        )
        if gh_err or not code:
            msg = gh_err or f"rz-ghidra не вернул псевдо-C для адреса 0x{target_addr:04X}."
            if "No function in Scope" in msg and target_addr < 0x100 and str(rz_arch).lower() in ("avr", "arm"):
                msg += (
                    " — адрес попадает в таблицу векторов прерываний (0x0000–0x00FF), "
                    "где Sleigh резервирует системные метки. Выберите адрес тела функции выше "
                    "таблицы векторов (например, >= 0x0068 для ATmega328P)."
                )
            elif not gh_err and err_text:
                first_err = next((ln.strip() for ln in err_text.splitlines() if ln.strip()), "")
                if first_err:
                    msg = f"{msg} ({first_err[:200]})"
            return {"success": False, "error": msg}
        return {
            "success": True,
            "address": target_addr,
            "address_hex": f"0x{target_addr:04X}",
            "code": code,
            "version": info["version"],
        }

    def analyze_firmware(
        self,
        input_firmware: Union[str, Path],
        mcu_type: str = "atmega328p",
        *,
        level: str = "aa",
        include_vars: bool = True,
        include_xrefs: bool = True,
        include_decompile: bool = False,
        max_vars_funcs: int = 200,
        max_decompile: int = 25,
    ) -> Dict[str, Any]:
        """
        Выполняет анализ прошивки в Rizin и извлекает `aflj` (функции),
        `axlj`/`axj` (xrefs), опционально `afvlj`/`afvj` (локальные переменные/аргументы)
        и `pdg` (псевдо-C через `rz-ghidra`).
        """
        info = self.get_version_info()
        if not info["installed"]:
            return {
                "success": False,
                "error": "Rizin не найден. Установите его через Настройки → Тулчейн или `python tools/install_rizin.py`.",
            }
        prof = get_mcu_profile(mcu_type)
        if not prof:
            return {"success": False, "error": f"Неизвестный профиль МК: {mcu_type}"}

        safe_level = level if level in ("a", "aa", "aaa", "aaaa") else "aa"
        rz_arch, rz_bits = prof.get("rizin_arch", (prof.get("architecture", "arm"), 32))
        rz_cpu = prof.get("rizin_cpu")
        big_endian = prof.get("endianness") == "big"
        loaded = load_firmware_segments(Path(input_firmware), default_base_addr=int(prof.get("default_base_addr", 0)))
        if not loaded:
            return {"success": False, "error": "Файл прошивки пуст."}

        exe = Path(info["path"])
        dialect = _rz_dialect(exe)
        an_cmds = _analysis_cmds(safe_level)
        all_functions: List[Dict[str, Any]] = []
        all_xrefs: List[Dict[str, Any]] = []
        seen_xrefs: set[Tuple[int, int, str]] = set()
        all_vars: Dict[int, Any] = {}
        decompiled: Dict[int, str] = {}
        warnings: List[str] = []
        do_decomp = bool(include_decompile and info.get("has_ghidra"))
        if include_decompile and not info.get("has_ghidra"):
            warnings.append("Плагин rz-ghidra не найден — декомпиляция pdg пропущена.")

        m_xref = "__MCU_RZ_XREFS__"
        m_var = "__MCU_RZ_VAR__"
        m_pdg = "__MCU_RZ_PDG__"

        with tempfile.TemporaryDirectory(prefix="mcu_rz_an_") as tmp:
            tmp_p = Path(tmp)
            for idx, (_sec_name, start, raw) in enumerate(loaded):
                seg_file = tmp_p / f"seg_{idx}.bin"
                seg_file.write_bytes(raw)

                cmds = [*an_cmds, "aflj"]
                if include_xrefs:
                    cmds.extend([f"{dialect['echo']} {m_xref}", dialect["xrefs"]])
                try:
                    out = self._run_rizin_cmd(
                        exe,
                        seg_file,
                        arch=str(rz_arch),
                        bits=int(rz_bits),
                        base_addr=int(start),
                        big_endian=big_endian,
                        cpu=str(rz_cpu) if rz_cpu else None,
                        commands="; ".join(cmds),
                    )
                except Exception as exc:
                    return {"success": False, "error": str(exc)}

                if include_xrefs and m_xref in out:
                    part_fn, _, part_xr = out.partition(m_xref)
                else:
                    part_fn, part_xr = out, ""

                seg_funcs: List[Dict[str, Any]] = []
                parsed_fn = _safe_json_loads(part_fn)
                if isinstance(parsed_fn, list):
                    for item in parsed_fn:
                        if isinstance(item, dict) and "offset" in item:
                            seg_funcs.append(item)
                            all_functions.append(item)

                if include_xrefs and part_xr.strip():
                    parsed_xr = _safe_json_loads(part_xr)
                    if isinstance(parsed_xr, list):
                        for item in parsed_xr:
                            if isinstance(item, dict):
                                all_xrefs.append(item)
                                frm_v = item.get("from", item.get("addr"))
                                to_v = item.get("to", item.get("ref"))
                                if frm_v is not None and to_v is not None:
                                    try:
                                        seen_xrefs.add((int(frm_v), int(to_v), str(item.get("type") or "DATA").upper()))
                                    except Exception:
                                        pass

                # Дополняем xrefs из полей `callrefs`/`codexrefs`/`datarefs`/`dataxrefs` в `aflj`
                if include_xrefs and seg_funcs:
                    for fn in seg_funcs:
                        fn_off = int(fn["offset"])
                        for ref_key in ("callrefs", "codexrefs", "datarefs", "dataxrefs"):
                            is_out = ref_key in ("callrefs", "datarefs")
                            default_kind = "CALL" if "call" in ref_key else "DATA"
                            for xr in fn.get(ref_key) or ():
                                if not isinstance(xr, dict):
                                    continue
                                frm_v = xr.get("from", fn_off if is_out else xr.get("addr"))
                                to_v = xr.get("to", xr.get("addr") if is_out else fn_off)
                                if frm_v is None or to_v is None:
                                    continue
                                try:
                                    fi, ti = int(frm_v), int(to_v)
                                except Exception:
                                    continue
                                rkind = str(xr.get("type") or default_kind).upper()
                                sig_key = (fi, ti, rkind)
                                if sig_key not in seen_xrefs:
                                    seen_xrefs.add(sig_key)
                                    all_xrefs.append({"from": fi, "to": ti, "type": rkind})

                # Второй проход для переменных `afvlj`/`afvj` и (опционально) `pdg` одним запуском на сегмент
                want_var_addrs = [int(f["offset"]) for f in seg_funcs[: max(0, int(max_vars_funcs))]] if include_vars else []
                want_pdg_addrs = (
                    [int(f["offset"]) for f in seg_funcs[: max(0, int(max_decompile) - len(decompiled))]]
                    if do_decomp
                    else []
                )
                if want_var_addrs or want_pdg_addrs:
                    sub_cmds = list(an_cmds)
                    for fa in want_var_addrs:
                        sub_cmds.append(f"{dialect['echo']} {m_var}{fa}")
                        sub_cmds.append(f"{dialect['vars']} @ 0x{fa:x}")
                    for fa in want_pdg_addrs:
                        sub_cmds.append(f"{dialect['echo']} {m_pdg}{fa}")
                        sub_cmds.append(f"pdg @ 0x{fa:x}")
                    stderr2: List[str] = []
                    try:
                        out2 = self._run_rizin_cmd(
                            exe,
                            seg_file,
                            arch=str(rz_arch),
                            bits=int(rz_bits),
                            base_addr=int(start),
                            big_endian=big_endian,
                            cpu=str(rz_cpu) if rz_cpu else None,
                            commands="; ".join(sub_cmds),
                            with_sleigh=bool(want_pdg_addrs),
                            stderr_out=stderr2,
                        )
                        before_dec = len(decompiled)
                        _parse_tagged_rz_output(out2, m_var, m_pdg, all_vars, decompiled)
                        got_dec = len(decompiled) - before_dec
                        if want_pdg_addrs and got_dec < len(want_pdg_addrs):
                            gh_errs = [
                                ln.strip()
                                for ln in "\n".join(stderr2).splitlines()
                                if "Ghidra Decompiler Error:" in ln
                            ]
                            if gh_errs:
                                if got_dec == 0:
                                    warnings.append(f"rz-ghidra (сегмент {idx}): {gh_errs[0]}")
                                else:
                                    warnings.append(
                                        f"rz-ghidra (сегмент {idx}): пропущено {len(want_pdg_addrs) - got_dec} ф-ций ({gh_errs[0]})."
                                    )
                    except Exception as exc:
                        warnings.append(f"Доп. извлечение {dialect['vars']}/pdg (сегмент {idx}): {exc}")

        return {
            "success": True,
            "version": info["version"],
            "has_ghidra": bool(info.get("has_ghidra")),
            "mcu_type": mcu_type,
            "functions": all_functions,
            "vars": all_vars,
            "xrefs": all_xrefs,
            "decompiled": decompiled,
            "warnings": warnings,
        }

    def get_function_cfg(
        self,
        input_firmware: Union[str, Path],
        address: int,
        mcu_type: str = "atmega328p",
    ) -> Dict[str, Any]:
        """Возвращает CFG функции из Rizin (`agf json @ addr` или `agfj @ addr` для r2)."""
        info = self.get_version_info()
        if not info["installed"]:
            return {"success": False, "error": "Rizin не найден."}
        prof = get_mcu_profile(mcu_type)
        if not prof:
            return {"success": False, "error": f"Неизвестный профиль МК: {mcu_type}"}
        rz_arch, rz_bits = prof.get("rizin_arch", (prof.get("architecture", "arm"), 32))
        rz_cpu = prof.get("rizin_cpu")
        big_endian = prof.get("endianness") == "big"
        loaded = load_firmware_segments(Path(input_firmware), default_base_addr=int(prof.get("default_base_addr", 0)))
        if not loaded:
            return {"success": False, "error": "Файл прошивки пуст."}
        target_addr = max(0, int(address))
        chosen = next((s for s in loaded if s[1] <= target_addr < s[1] + len(s[2])), loaded[0])
        exe = Path(info["path"])
        dialect = _rz_dialect(exe)
        with tempfile.TemporaryDirectory(prefix="mcu_rz_cfg_") as td:
            bin_file = Path(td) / "seg.bin"
            bin_file.write_bytes(chosen[2])
            try:
                out = self._run_rizin_cmd(
                    exe,
                    bin_file,
                    arch=str(rz_arch),
                    bits=int(rz_bits),
                    base_addr=int(chosen[1]),
                    big_endian=big_endian,
                    cpu=str(rz_cpu) if rz_cpu else None,
                    commands=f"aa; aac; s 0x{target_addr:x}; af; {dialect['cfg']} @ 0x{target_addr:x}",
                )
            except Exception as exc:
                return {"success": False, "error": str(exc)}
        parsed = _safe_json_loads(out)
        if isinstance(parsed, dict) and isinstance(parsed.get("nodes"), list) and parsed["nodes"]:
            cfg_obj = dict(parsed)
            cfg_obj.setdefault("name", f"fcn.{target_addr:08x}")
            cfg_obj.setdefault("offset", target_addr)
            return {"success": True, "address": target_addr, "cfg": cfg_obj}
        if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
            return {"success": True, "address": target_addr, "cfg": parsed[0]}
        return {"success": False, "error": f"Rizin не вернул CFG для 0x{target_addr:04X}."}

    @staticmethod
    def _find_sleigh_home(exe: Path) -> Optional[Path]:
        """Ищет каталог `rz_ghidra_sleigh` рядом с `rizin.exe` (в т.ч. в портативной сборке Cutter)."""
        root_dir = exe.parent.parent if exe.parent.name.lower() == "bin" else exe.parent
        direct = root_dir / "lib" / "rizin" / "plugins" / "rz_ghidra_sleigh"
        if direct.is_dir():
            return direct.resolve()
        for pat in (
            "lib/**/plugins/rz_ghidra_sleigh",
            "plugins/**/rz_ghidra_sleigh",
            "share/**/rz_ghidra_sleigh",
        ):
            for cand in sorted(root_dir.glob(pat)):
                if cand.is_dir():
                    return cand.resolve()
        return None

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
        with_sleigh: bool = False,
        stderr_out: Optional[List[str]] = None,
    ) -> str:
        cmd = [
            str(exe),
            "-N",
            "-q",
            "-e", "scr.interactive=false",
            "-e", "scr.color=0",
            "-e", "cfg.sandbox=true",
        ]
        # Передаём SLEIGHHOME через переменную окружения (в Rizin 0.9+ CLI `-e ghidra.sleighhome=...`
        # выполняется до `rz_core_loadlibs()` и отклоняется как неизвестный ключ; env также надёжно
        # работает с путями, содержащими пробелы, и при `cfg.sandbox=true`).
        sleigh_dir = self._find_sleigh_home(exe) if with_sleigh else None
        # В Rizin 0.9+ `-e cfg.bigendian=...` запрещён; требуется `-E big` / `-E little`
        if big_endian:
            if _is_radare2(exe):
                cmd.extend(["-e", "cfg.bigendian=true"])
            else:
                cmd.extend(["-E", "big"])
        cmd.extend([
            "-a", arch,
            "-b", str(bits),
            "-n",
            "-m", f"0x{base_addr:x}",
        ])
        if cpu:
            cmd.extend(["-e", f"asm.cpu={cpu}"])
        cmd.extend(["-c", commands, str(bin_file)])

        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                creationflags=win_creation_flags(),
                timeout=SUBPROCESS_TIMEOUT_SEC,
                env=_rz_env(sleigh_dir),
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"{exe.name} превысил таймаут ({SUBPROCESS_TIMEOUT_SEC} с).") from exc
        if stderr_out is not None and proc.stderr:
            stderr_out.append(proc.stderr)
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
        dialect = _rz_dialect(exe)

        with tempfile.TemporaryDirectory(prefix="mcu_rizin_") as tmp:
            tmp_p = Path(tmp)
            for idx, (sec_name, start, raw) in enumerate(loaded):
                segments_meta.append({"name": sec_name, "start": start, "end": start + len(raw)})
                seg_file = tmp_p / f"seg_{idx}.bin"
                seg_file.write_bytes(raw)
                est_insns = min(_MAX_DISASM_INSNS, max(16, len(raw) // 2 + 16))
                dis_cmd = f"pDj {len(raw)} @ 0x{start:x}" if len(raw) <= 65536 else f"pdj {est_insns} @ 0x{start:x}"
                commands = f"aa; aac; aflj; {dialect['echo']} {marker}; {dis_cmd}"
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
                fn_json = _safe_json_loads(part_fn)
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

                dis_json = _safe_json_loads(part_dis)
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
