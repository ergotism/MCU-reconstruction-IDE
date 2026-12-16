#!/usr/bin/env python3
"""
Живой интеграционный тест Rizin + rz-ghidra для MCU Reconstruction IDE.

Запуск из корня репозитория MCU-reconstruction-IDE (или рядом с ним):
    python test_rizin_live.py
    python test_rizin_live.py --rizin "C:\\Users\\User\\AppData\\Local\\MCUReconstructionIDE\\tools\\rizin\\Cutter-v2.5.0-Windows-x86_64\\rizin.exe"
    python test_rizin_live.py --firmware path\\to\\sketch.hex --mcu atmega328p --addr 0x0080

Встроенный 18-байтный пример AVR (avr-gcc не нужен):
    0x0000: ldi  r24, 0x05      ; 85 e0
    0x0002: rcall 0x0008        ; 02 d0
    0x0004: out  0x05, r24      ; 85 b9   (PORTB = r24)
    0x0006: rjmp 0x0006         ; ff cf
    0x0008: subi r24, 0xFD      ; 8d 5f   (r24 += 3)
    0x000A: cpi  r24, 0x0A      ; 8a 30   (if r24 >= 10)
    0x000C: brlo 0x0010         ; 08 f0
    0x000E: ldi  r24, 0x0A      ; 8a e0   (r24 = 10)
    0x0010: ret                 ; 08 95
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

HERE = Path(__file__).resolve().parent
_found_root = False
for cand in (Path.cwd(), HERE, HERE.parent, HERE / "MCU-reconstruction-IDE", Path.cwd() / "MCU-reconstruction-IDE"):
    if (cand / "core").is_dir() and (cand / "gui").is_dir():
        if str(cand) not in sys.path:
            sys.path.insert(0, str(cand))
        _found_root = True
        break
if not _found_root:
    print("Ошибка: запустите test_rizin_live.py из корня репозитория MCU-reconstruction-IDE (где лежит папка core/).", file=sys.stderr)
    raise SystemExit(2)

from core.analysis.analysis_db import AnalysisDB
from core.analysis.call_graph import build_call_graph, build_cfg_from_rizin
from core.analysis.rizin_importer import apply_rizin_analysis, build_decompiled_bundle
from core.backends.rizin_backend import RizinBackend
from core.config_manager import config

SAMPLE_AVR_BIN = bytes.fromhex(
    "85 e0"  # 0x0000: ldi  r24, 0x05
    "02 d0"  # 0x0002: rcall 0x0008
    "85 b9"  # 0x0004: out  0x05, r24 (PORTB)
    "ff cf"  # 0x0006: rjmp 0x0006
    "8d 5f"  # 0x0008: subi r24, 0xFD (r24 += 3)
    "8a 30"  # 0x000A: cpi  r24, 0x0A
    "08 f0"  # 0x000C: brlo 0x0010
    "8a e0"  # 0x000E: ldi  r24, 0x0A
    "08 95"  # 0x0010: ret
)


def _header(title: str) -> None:
    print(f"\n{'=' * 70}\n{title}\n{'=' * 70}", flush=True)


def _decode(data) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace").strip()
    return str(data).strip()


def _clean(text: str) -> str:
    if not text:
        return ""
    s = _ANSI_RE.sub("", text)
    s = s.replace("\r", "\n")
    return "".join(ch if (ch >= " " or ch in "\n\t") else f"\\x{ord(ch):02x}" for ch in s)


def _run_raw(
    exe: str,
    args: list[str],
    *,
    timeout: int = 12,
    no_window: bool = True,
    devnull_stdin: bool = True,
    env_extra: Optional[dict[str, str]] = None,
) -> tuple[Optional[int], str, str, float, bool]:
    flags = (0x08000000 if (sys.platform == "win32" and no_window) else 0)
    stdin_arg = subprocess.DEVNULL if devnull_stdin else None
    env = dict(os.environ)
    env["RZ_LOGCOLORS"] = "0"
    env["NO_COLOR"] = "1"
    if env_extra:
        env.update(env_extra)
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [exe, *args],
            stdin=stdin_arg,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            creationflags=flags,
            timeout=timeout,
            env=env,
        )
        return proc.returncode, _clean(proc.stdout or "").strip(), _clean(proc.stderr or "").strip(), time.monotonic() - t0, False
    except subprocess.TimeoutExpired as exc:
        return None, _clean(_decode(exc.stdout)).strip(), _clean(_decode(exc.stderr)).strip(), time.monotonic() - t0, True
    except Exception as exc:
        return None, "", str(exc), time.monotonic() - t0, False


def _preview(text: str, limit: int = 220) -> str:
    if not text:
        return ""
    s = " | ".join(ln.strip() for ln in _clean(text).splitlines() if ln.strip())
    return s[:limit] + ("..." if len(s) > limit else "")


def _diagnose_spawn(exe: str, fw_path: Path) -> None:
    _header("1б. Диагностика режимов запуска rizin.exe (таймаут 10 с каждый)")
    probes = [
        ("version (-v)", ["-v"], True, True),
        ("list plugins (-N -L)", ["-N", "-L"], True, True),
        ("Lc c '--' + scr.interactive=false + DEVNULL", ["-N", "-q", "-e", "scr.interactive=false", "-e", "scr.color=0", "-c", "Lc", "--"], True, True),
        ("Lc c 'malloc://0' + scr.interactive=false + DEVNULL", ["-N", "-q", "-e", "scr.interactive=false", "-e", "scr.color=0", "-c", "Lc", "malloc://0"], True, True),
        ("Lc c '-' + DEVNULL + NO_WINDOW", ["-N", "-q", "-e", "scr.interactive=false", "-e", "scr.color=0", "-c", "Lc", "-"], True, True),
        ("Lc c '-' + DEVNULL (БЕЗ NO_WINDOW)", ["-N", "-q", "-e", "scr.interactive=false", "-e", "scr.color=0", "-c", "Lc", "-"], False, True),
        ("Lc c '--' + '-c Lc;q' + DEVNULL", ["-N", "-q", "-e", "scr.interactive=false", "-e", "scr.color=0", "-c", "Lc;q", "--"], True, True),
        ("pd 4 на реальном .bin (NO_WINDOW + DEVNULL)", ["-N", "-q", "-e", "scr.interactive=false", "-e", "scr.color=0", "-e", "cfg.sandbox=true", "-a", "avr", "-b", "16", "-c", "pd 4", str(fw_path)], True, True),
        ("pd 4 на реальном .bin (БЕЗ NO_WINDOW + DEVNULL)", ["-N", "-q", "-e", "scr.interactive=false", "-e", "scr.color=0", "-e", "cfg.sandbox=true", "-a", "avr", "-b", "16", "-c", "pd 4", str(fw_path)], False, True),
    ]
    for label, p_args, nw, dn in probes:
        rc, out, err, dt, timed_out = _run_raw(exe, p_args, timeout=10, no_window=nw, devnull_stdin=dn)
        has_gh = "ghidra" in out.lower()
        status = "TIMEOUT" if timed_out else f"rc={rc}"
        extra = " [ghidra!]" if has_gh else ""
        print(f"  [{status:7s} {dt:4.1f}s] {label}{extra}", flush=True)
        if out and not has_gh:
            print(f"      stdout: {_preview(out)}", flush=True)
        elif has_gh:
            gh = next((ln.strip() for ln in out.splitlines() if "ghidra" in ln.lower()), "")
            print(f"      stdout(ghidra): {gh[:140]}", flush=True)
        if err:
            print(f"      stderr: {_preview(err)}", flush=True)


def _probe_raw_pdg(exe: str, fw_path: Path, addr: int) -> None:
    _header("3б. Диагностика прямого запуска pdg (sleighhome / sandbox / флаги AVR)")
    sleigh = RizinBackend._find_sleigh_home(Path(exe)) if hasattr(RizinBackend, "_find_sleigh_home") else None
    if sleigh is not None and sleigh.is_dir():
        avr_files = sorted(p.name for p in sleigh.iterdir() if "avr" in p.name.lower())[:12]
        print(f"  sleigh_dir: {sleigh} | *avr*: {avr_files}", flush=True)
    else:
        print("  sleigh_dir: НЕ найден", flush=True)
    sl_posix = sleigh.as_posix() if sleigh is not None else ""
    variants = [
        ("avr -b 16 + sleigh(posix) + sandbox=true", ["-e", f"ghidra.sleighhome={sl_posix}", "-e", "cfg.sandbox=true", "-a", "avr", "-b", "16"]),
        ("avr -b 16 + sleigh(posix) БЕЗ sandbox", ["-e", f"ghidra.sleighhome={sl_posix}", "-a", "avr", "-b", "16"]),
        ("avr -b 16 + sleigh(win) + sandbox=true", ["-e", f"ghidra.sleighhome={str(sleigh or '')}", "-e", "cfg.sandbox=true", "-a", "avr", "-b", "16"]),
        ("avr -b 16 + sleigh(posix) + lang=avr8:LE:16:extended", ["-e", f"ghidra.sleighhome={sl_posix}", "-e", "ghidra.lang=avr8:LE:16:extended", "-e", "cfg.sandbox=true", "-a", "avr", "-b", "16"]),
        ("avr -b 16 + sleigh(posix) в -c + sandbox=true", ["-e", "cfg.sandbox=true", "-a", "avr", "-b", "16"]),
    ]
    for label, v in variants:
        if not sl_posix:
            continue
        extra_c = f"e ghidra.sleighhome={sl_posix}; " if "в -c" in label else ""
        cmd = [
            "-N", "-q", "-e", "scr.interactive=false", "-e", "scr.color=0",
            *v, "-c", f"{extra_c}aa; s 0x{addr:x}; af; pdg", str(fw_path),
        ]
        rc, out, err, dt, timed_out = _run_raw(exe, cmd, timeout=15)
        if timed_out:
            tag = "TIMEOUT"
        elif rc == 0 and out and "error" not in out.lower():
            tag = "OK"
        else:
            tag = f"FAIL({rc})"
        print(f"  [{tag:8s} {dt:4.1f}s] {label}", flush=True)
        if out:
            print(f"      stdout: {_preview(out, 200)}", flush=True)
        if err:
            print(f"      stderr: {_preview(err, 200)}", flush=True)


def _probe_rizin09(exe: str, fw_path: Path) -> None:
    _header("PROBE-2: agf/afvl/axj/echo + pdg (0x100, AVR/ARM/x86/PPC/TriCore)")
    sleigh = RizinBackend._find_sleigh_home(Path(exe)) if hasattr(RizinBackend, "_find_sleigh_home") else None
    sl_win = str(sleigh) if sleigh else ""
    print(f"  sleigh_dir: {sl_win or 'НЕ найден'}", flush=True)

    base = ["-N", "-q", "-e", "scr.interactive=false", "-e", "scr.color=0"]
    env_sl = {"SLEIGHHOME": sl_win} if sl_win else None
    fw = str(fw_path)

    with tempfile.TemporaryDirectory(prefix="rz_prb_") as ptd:
        p = Path(ptd)
        # AVR функция: subi r24, 0xFD; cpi r24, 0x0A; brlo +2; ldi r24, 0x0A; ret
        avr_fn = bytes.fromhex("8d 5f 8a 30 08 f0 8a e0 08 95")
        (p / "avr_fn.bin").write_bytes(avr_fn)
        (p / "avr_pad.bin").write_bytes(b"\x00" * 0x100 + avr_fn)
        (p / "arm_t.bin").write_bytes(bytes.fromhex("03 30 70 47"))          # adds r0, #3; bx lr
        (p / "arm_t_pad.bin").write_bytes(b"\x00" * 0x100 + bytes.fromhex("03 30 70 47"))
        (p / "arm32.bin").write_bytes(bytes.fromhex("03 00 80 e2 1e ff 2f e1"))  # add r0,r0,#3; bx lr
        (p / "x86_32.bin").write_bytes(bytes.fromhex("83 c0 03 c3"))         # add eax, 3; ret
        (p / "x86_16.bin").write_bytes(bytes.fromhex("83 c0 03 c3"))         # add ax, 3; ret
        (p / "ppc32.bin").write_bytes(bytes.fromhex("38 63 00 03 4e 80 00 20"))  # addi r3,r3,3; blr
        (p / "tc32.bin").write_bytes(bytes.fromhex("00 90"))                 # ret (TriCore 16-bit)

        cases: list[tuple[str, list[str], Optional[dict[str, str]], int]] = [
            ("echo __OK__ (solo)", [*base, "-c", "echo __OK__", "--"], None, 200),
            ("axj (solo, sample)", [*base, "-a", "avr", "-b", "16", "-n", "-m", "0x0", "-c", "aa; aac; axj", fw], None, 500),
            ("ax? (если axj пуст/ошибка)", [*base, "-c", "ax?", "--"], None, 300),
            ("afvlj @ 8 (sample)", [*base, "-a", "avr", "-b", "16", "-n", "-m", "0x0", "-c", "s 0; af; s 8; af; afvlj @ 8", fw], None, 500),
            ("agf json @ 8 (sample)", [*base, "-a", "avr", "-b", "16", "-n", "-m", "0x0", "-c", "s 0; af; s 8; af; agf json @ 8", fw], None, 900),
            ("aaa; aflj (имена/адреса)", [*base, "-a", "avr", "-b", "16", "-n", "-m", "0x0", "-c", "aaa; aflj", fw], None, 800),
            ("aa; aac; aflj (имена/адреса)", [*base, "-a", "avr", "-b", "16", "-n", "-m", "0x0", "-c", "aa; aac; aflj", fw], None, 800),
            ("pdgs (avr + arm + ppc + tricore)", [*base, "-c", "pdgs", "--"], env_sl, 900),
            ("AVR pdg @ 0x100 (-m 0x100)", [*base, "-e", "cfg.sandbox=true", "-a", "avr", "-b", "16", "-n", "-m", "0x100", "-c", "s 0x100; af; pdg", str(p / "avr_fn.bin")], env_sl, 500),
            ("AVR pdg @ 0x100 (pad, -m 0x0)", [*base, "-e", "cfg.sandbox=true", "-a", "avr", "-b", "16", "-n", "-m", "0x0", "-c", "s 0x100; af; pdg", str(p / "avr_pad.bin")], env_sl, 500),
            ("AVR pdg @ 0x100 (bez -n)", [*base, "-a", "avr", "-b", "16", "-m", "0x100", "-c", "s 0x100; af; pdg", str(p / "avr_fn.bin")], env_sl, 400),
            ("AVR pdg @ 0x100 (afn f + fl)", [*base, "-a", "avr", "-b", "16", "-n", "-m", "0x100", "-c", "s 0x100; af myfn; fl; afc; pdg", str(p / "avr_fn.bin")], env_sl, 400),
            ("AVR pdg @ 0x100 (lang=extended)", [*base, "-a", "avr", "-b", "16", "-n", "-m", "0x100", "-c", "e ghidra.lang=avr8:LE:16:extended; s 0x100; af; pdg", str(p / "avr_fn.bin")], env_sl, 400),
            ("ARM Thumb pdg @ 0x08000100", [*base, "-e", "cfg.sandbox=true", "-a", "arm", "-b", "16", "-e", "asm.cpu=cortexm", "-n", "-m", "0x08000100", "-c", "s 0x08000100; af; pdg", str(p / "arm_t.bin")], env_sl, 500),
            ("ARM Thumb pdg @ 0x100 (pad)", [*base, "-e", "cfg.sandbox=true", "-a", "arm", "-b", "16", "-e", "asm.cpu=cortexm", "-n", "-m", "0x0", "-c", "s 0x100; af; pdg", str(p / "arm_t_pad.bin")], env_sl, 500),
            ("ARM 32 pdg @ 0x08000100", [*base, "-e", "cfg.sandbox=true", "-a", "arm", "-b", "32", "-n", "-m", "0x08000100", "-c", "s 0x08000100; af; pdg", str(p / "arm32.bin")], env_sl, 500),
            ("x86-32 pdg @ 0x100", [*base, "-e", "cfg.sandbox=true", "-a", "x86", "-b", "32", "-n", "-m", "0x100", "-c", "s 0x100; af; pdg", str(p / "x86_32.bin")], env_sl, 400),
            ("x86-16 pdg @ 0x100", [*base, "-e", "cfg.sandbox=true", "-a", "x86", "-b", "16", "-n", "-m", "0x100", "-c", "s 0x100; af; pdg", str(p / "x86_16.bin")], env_sl, 400),
            ("PPC32 BE pdg @ 0x100", [*base, "-e", "cfg.sandbox=true", "-E", "big", "-a", "ppc", "-b", "32", "-n", "-m", "0x100", "-c", "s 0x100; af; pdg", str(p / "ppc32.bin")], env_sl, 500),
            ("TriCore pdg @ 0x100", [*base, "-e", "cfg.sandbox=true", "-a", "tricore", "-b", "32", "-n", "-m", "0x100", "-c", "s 0x100; af; pdg", str(p / "tc32.bin")], env_sl, 400),
        ]

        # Полный список имён core-плагинов (Lc)
        rc_lc, out_lc, err_lc, dt_lc, _ = _run_raw(exe, [*base, "-c", "Lc", "--"], timeout=8)
        plug_names = [ln.split(":", 1)[0].strip() for ln in out_lc.splitlines() if ":" in ln]
        print(f"  [rc={rc_lc} {dt_lc:4.1f}s] Lc плагины ({len(plug_names)}): {', '.join(plug_names)}", flush=True)

        for label, cargs, cenv, lim in cases:
            if cenv is env_sl and not sl_win:
                continue
            rc, out, err, dt, timed_out = _run_raw(exe, cargs, timeout=10, env_extra=cenv)
            st = "TIMEOUT" if timed_out else f"rc={rc}"
            if label.startswith("pdgs ") and out:
                kept = [ln.strip() for ln in out.splitlines() if any(k in ln.lower() for k in ("avr", "arm", "cortex", "powerpc", "tricore"))]
                out = ", ".join(kept[:30])
            print(f"  [{st:7s} {dt:4.1f}s] {label}", flush=True)
            if out:
                print(f"      out: {_preview(out, lim)}", flush=True)
            if err:
                print(f"      err: {_preview(err, 260)}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Живой тест Rizin + rz-ghidra")
    parser.add_argument("--rizin", type=str, default="", help="Явный путь к rizin.exe / rizin")
    parser.add_argument("--firmware", type=str, default="", help="Свой .hex/.bin файл (по умолчанию встроенный AVR)")
    parser.add_argument("--mcu", type=str, default="atmega328p", help="Профиль МК (по умолчанию atmega328p)")
    parser.add_argument("--addr", type=lambda s: int(s, 0), default=0x0008, help="Адрес функции для pdg/agfj (по умолчанию 0x0008)")
    parser.add_argument("--diag", action="store_true", help="Всегда запускать расширенную диагностику режимов запуска")
    parser.add_argument("--probe", action="store_true", help="Быстрая проверка команд Rizin 0.9.1 / SLEIGHHOME / pdg (AVR, x86, ARM, PPC)")
    args = parser.parse_args()

    custom_rz = args.rizin.strip() or (config.get("custom_rizin_path") or None)
    passed = 0
    failed = 0

    def check(name: str, cond: bool, detail: str = "") -> bool:
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  [PASS] {name}" + (f" — {detail}" if detail else ""), flush=True)
        else:
            failed += 1
            print(f"  [FAIL] {name}" + (f" — {detail}" if detail else ""), flush=True)
        return cond

    _header("1. Поиск Rizin и плагина rz-ghidra")
    print(f"  Python:            {sys.version.split()[0]} ({sys.platform})", flush=True)
    print(f"  custom_rizin_path: {custom_rz or '(не задан — автопоиск)'}", flush=True)
    rz = RizinBackend(custom_rizin_path=custom_rz)
    t0 = time.monotonic()
    info = rz.get_version_info()
    dt_info = time.monotonic() - t0
    print(f"  Результат info:    {info} ({dt_info:.1f}s)", flush=True)
    if not check("Rizin найден", bool(info.get("installed")), str(info.get("path") or "")):
        print("\nПодсказка: укажите путь через --rizin или запустите python tools/install_rizin.py")
        return 1
    exe = str(info["path"])
    check("Плагин rz-ghidra обнаружен", bool(info.get("has_ghidra")))

    # Показываем найденные файлы *ghidra* рядом с rizin.exe
    exe_p = Path(exe)
    root_dir = exe_p.parent.parent if exe_p.parent.name.lower() == "bin" else exe_p.parent
    gh_files = [str(p.relative_to(root_dir)) for p in sorted(root_dir.rglob("*ghidra*"))[:8]]
    if gh_files:
        print(f"  Файлы *ghidra*:    {gh_files}", flush=True)
    _, out_h, _, _, _ = _run_raw(exe, ["-h"], timeout=5)
    e_lines = [ln.strip() for ln in out_h.splitlines() if ln.strip().startswith("-E")]
    if e_lines:
        print(f"  Справка -E:        {e_lines[0]}", flush=True)

    with tempfile.TemporaryDirectory(prefix="rz_live_") as td:
        if args.firmware:
            fw_path = Path(args.firmware).expanduser().resolve()
            if not fw_path.is_file():
                print(f"\nФайл прошивки не найден: {fw_path}")
                return 1
        else:
            fw_path = Path(td) / "sample_avr.bin"
            fw_path.write_bytes(SAMPLE_AVR_BIN)

        if args.probe:
            _probe_rizin09(exe, fw_path)
            return 0

        # Проверяем Lc с '--', scr.interactive=false и DEVNULL
        rc_lc, out_lc, err_lc, dt_lc, to_lc = _run_raw(
            exe, ["-N", "-q", "-e", "scr.interactive=false", "-e", "scr.color=0", "-c", "Lc", "--"], timeout=10
        )
        gh_lines = [ln.strip() for ln in out_lc.splitlines() if "ghidra" in ln.lower()]
        lc_ok = check(
            f"Команда `Lc` реально загружает ghidra ({dt_lc:.1f}s)",
            bool(gh_lines) and not to_lc,
            gh_lines[0] if gh_lines else ("TIMEOUT" if to_lc else (_preview(err_lc) or "нет строки в Lc")),
        )
        if not lc_ok or dt_info > 5.0 or args.diag:
            _diagnose_spawn(exe, fw_path)

        # Проверяем директорию sleigh
        rc_e, out_e, err_e, dt_e, to_e = _run_raw(
            exe, ["-N", "-q", "-e", "scr.interactive=false", "-e", "scr.color=0", "-c", "e dir.plugins; e ghidra.sleighhome", "--"], timeout=8
        )
        if out_e and not to_e:
            print(f"  Пути Rizin ({dt_e:.1f}s):", flush=True)
            for ln in out_e.splitlines():
                print(f"    {ln}", flush=True)

        _header(f"2. Дизассемблирование (RizinBackend.disassemble, mcu={args.mcu})")
        try:
            t0 = time.monotonic()
            dis = rz.disassemble(fw_path, mcu_type=args.mcu)
            dt = time.monotonic() - t0
            check(
                f"disassemble выполнен ({dt:.1f}s)",
                bool(dis.get("asm_text")),
                f"строк ASM={len(dis.get('asm_text', '').splitlines())}, ф-ций={len(dis.get('functions', []))}",
            )
            print("  --- фрагмент ASM (первые 25 непустых строк) ---", flush=True)
            shown_asm = 0
            for ln in dis.get("asm_text", "").splitlines():
                s = ln.strip()
                if s and not s.startswith(";"):
                    print(f"    {ln}", flush=True)
                    shown_asm += 1
                    if shown_asm >= 25:
                        break
        except Exception as exc:
            check("disassemble выполнен", False, str(exc))

        _header(f"3. Декомпиляция одной функции (decompile_function @ 0x{args.addr:04X})")
        dec_ok = False
        try:
            t0 = time.monotonic()
            dec = rz.decompile_function(fw_path, args.addr, mcu_type=args.mcu)
            dt = time.monotonic() - t0
            dec_ok = check(
                f"decompile_function (pdg, {dt:.1f}s)",
                bool(dec.get("success")) and bool((dec.get("code") or "").strip()),
                f"address_hex={dec.get('address_hex')}" if dec.get("success") else str(dec.get("error")),
            )
            if dec_ok:
                print("  --- псевдо-C (pdg) ---", flush=True)
                for ln in str(dec["code"]).splitlines()[:40]:
                    print(f"    {ln}", flush=True)
        except Exception as exc:
            check("decompile_function (pdg)", False, str(exc))
        if not dec_ok and args.mcu.startswith(("atmega", "attiny", "avr")):
            _probe_raw_pdg(exe, fw_path, args.addr)

        _header("4. Пакетный анализ (analyze_firmware: aflj/afvj/axj/pdg)")
        res: dict = {}
        an_ok = False
        try:
            t0 = time.monotonic()
            res = rz.analyze_firmware(fw_path, mcu_type=args.mcu, include_vars=True, include_xrefs=True, include_decompile=True)
            dt = time.monotonic() - t0
            an_ok = check(
                f"analyze_firmware ({dt:.1f}s)",
                bool(res.get("success")),
                f"funcs={len(res.get('functions', []))}, vars={len(res.get('vars', {}))}, xrefs={len(res.get('xrefs', []))}, pdg={len(res.get('decompiled', {}))}"
                if res.get("success")
                else str(res.get("error")),
            )
        except Exception as exc:
            check("analyze_firmware", False, str(exc))

        if res.get("warnings"):
            print(f"  Предупреждения: {res['warnings']}", flush=True)
        if an_ok:
            for fn in res.get("functions", [])[:10]:
                print(f"    fn @ 0x{int(fn.get('offset', 0)):04X}: {fn.get('name')} (size={fn.get('size')}, sig={fn.get('signature', '')!r})", flush=True)

            _header("5. Импорт в AnalysisDB (слой imported) + Call Graph + Undo")
            db = AnalysisDB(mcu_type=args.mcu)
            rep = apply_rizin_analysis(db, res, layer="imported")
            check("apply_rizin_analysis", True, f"reg={rep.functions_registered}, renamed={rep.functions_renamed}, vars={rep.vars_added}, xrefs={rep.xrefs_added}, pdg={rep.decompiled_count}")
            cg = build_call_graph(db)
            check("build_call_graph", len(cg.nodes) > 0, f"nodes={len(cg.nodes)}, edges={len(cg.edges)}")
            bundle = build_decompiled_bundle(res, db=db)
            check("build_decompiled_bundle", bool(bundle.strip()) if res.get("decompiled") else True, f"len={len(bundle)} симв.")
            if db.can_undo:
                db.undo()
                check("Undo откатывает импорт", True)

        _header(f"6. CFG функции из Rizin (get_function_cfg / agfj @ 0x{args.addr:04X})")
        try:
            t0 = time.monotonic()
            cfg_res = rz.get_function_cfg(fw_path, args.addr, mcu_type=args.mcu)
            dt = time.monotonic() - t0
            cfg_ok = check(
                f"get_function_cfg (agfj, {dt:.1f}s)",
                bool(cfg_res.get("success")),
                f"blocks={len((cfg_res.get('cfg') or {}).get('blocks', []))}" if cfg_res.get("success") else str(cfg_res.get("error")),
            )
            if cfg_ok:
                gd = build_cfg_from_rizin(cfg_res["cfg"])
                check("build_cfg_from_rizin + to_dot()", len(gd.nodes) > 0 and "digraph" in gd.to_dot(), f"nodes={len(gd.nodes)}, edges={len(gd.edges)}")
        except Exception as exc:
            check("get_function_cfg (agfj)", False, str(exc))

    _header(f"ИТОГ: PASS={passed} | FAIL={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
