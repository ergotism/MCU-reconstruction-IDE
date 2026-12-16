#!/usr/bin/env python3
"""
Безопасный установщик Rizin и плагина rz-ghidra для MCU Reconstruction IDE.

Почему Rizin + rz-ghidra не ставятся через pip:
это нативные C/C++ бинарники (без Java). На Windows официальный архив
`rizinorg/cutter` содержит согласованную по ABI сборку `rizin.exe`,
`core_ghidra.dll` и файлы спецификаций `rz_ghidra_sleigh` (включая `avr8.sla`),
поэтому компиляция из исходников не требуется.

Примеры запуска:
    python tools/install_rizin.py                 # Windows: Rizin + rz-ghidra (~134 МБ)
    python tools/install_rizin.py --rizin-only    # Windows: только Rizin CLI (~12 МБ)
    python tools/install_rizin.py --check         # проверить текущую установку
    python tools/install_rizin.py --dest D:\\tools\\rizin
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Callable, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config_manager import config, get_default_tools_dir

# Проверенные официальные релизы rizinorg на GitHub (декабрь 2026)
RIZIN_VERSION = "v0.9.1"
CUTTER_VERSION = "v2.5.0"

ARTIFACTS: dict[str, dict[str, str]] = {
    "win64_bundle": {
        "name": f"Cutter-{CUTTER_VERSION}-Windows-x86_64.zip",
        "url": f"https://github.com/rizinorg/cutter/releases/download/{CUTTER_VERSION}/Cutter-{CUTTER_VERSION}-Windows-x86_64.zip",
        "desc": f"Rizin + rz-ghidra (официальная сборка Cutter {CUTTER_VERSION}, ~134 МБ)",
    },
    "win64_rizin": {
        "name": f"rizin-windows-shared64-{RIZIN_VERSION}.zip",
        "url": f"https://github.com/rizinorg/rizin/releases/download/{RIZIN_VERSION}/rizin-windows-shared64-{RIZIN_VERSION}.zip",
        "desc": f"Rizin CLI {RIZIN_VERSION} без rz-ghidra (~12 МБ)",
    },
    "linux64_rizin": {
        "name": f"rizin-{RIZIN_VERSION}-static-x86_64.tar.xz",
        "url": f"https://github.com/rizinorg/rizin/releases/download/{RIZIN_VERSION}/rizin-{RIZIN_VERSION}-static-x86_64.tar.xz",
        "desc": f"Rizin CLI {RIZIN_VERSION} static Linux x86_64 (~131 МБ)",
    },
    "linux64_cutter": {
        "name": f"Cutter-{CUTTER_VERSION}-Linux-x86_64.AppImage",
        "url": f"https://github.com/rizinorg/cutter/releases/download/{CUTTER_VERSION}/Cutter-{CUTTER_VERSION}-Linux-x86_64.AppImage",
        "desc": f"Cutter {CUTTER_VERSION} AppImage (содержит Rizin + rz-ghidra)",
    },
}


def select_artifact(
    *,
    with_ghidra: bool = True,
    sys_platform: Optional[str] = None,
    machine: Optional[str] = None,
) -> dict[str, str]:
    """Подбирает официальный архив под ОС и архитектуру."""
    plat = (sys_platform or sys.platform).lower()
    mach = (machine or platform.machine() or "").lower()
    is_x64 = mach in ("amd64", "x86_64", "x64")

    if plat.startswith("win"):
        if not is_x64:
            raise RuntimeError(f"Готовые сборки Rizin поддерживают только Windows x86_64 (обнаружено: {mach}).")
        return dict(ARTIFACTS["win64_bundle" if with_ghidra else "win64_rizin"])

    if plat.startswith("linux"):
        if not is_x64:
            raise RuntimeError(f"Готовые статические сборки доступны для Linux x86_64 (обнаружено: {mach}).")
        return dict(ARTIFACTS["linux64_rizin"])

    raise RuntimeError(
        f"Автоустановка пока поддерживает Windows x64 и Linux x64 (текущая ОС: {plat}/{mach}). "
        "Установите Rizin вручную: https://github.com/rizinorg/rizin/releases"
    )


def _safe_extract_zip(archive_path: Path, dest_dir: Path) -> None:
    """Безопасная распаковка ZIP с защитой от Zip-Slip (path traversal)."""
    dest_resolved = dest_dir.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive_path, "r") as zf:
        for member in zf.infolist():
            member_path = (dest_resolved / member.filename).resolve()
            try:
                member_path.relative_to(dest_resolved)
            except ValueError as exc:
                raise ValueError(f"Обнаружен небезопасный путь в ZIP-архиве: {member.filename!r}") from exc
            # Пропускаем симлинки в ZIP
            if (member.external_attr >> 16) & 0o170000 == 0o120000:
                continue
            if member.is_dir():
                member_path.mkdir(parents=True, exist_ok=True)
            else:
                member_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member, "r") as src, open(member_path, "wb") as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 256)


def _safe_extract_tar(archive_path: Path, dest_dir: Path) -> None:
    """Безопасная распаковка tar.xz с защитой от Tar-Slip и симлинков."""
    dest_resolved = dest_dir.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:*") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk():
                continue
            member_path = (dest_resolved / member.name).resolve()
            try:
                member_path.relative_to(dest_resolved)
            except ValueError as exc:
                raise ValueError(f"Обнаружен небезопасный путь в TAR-архиве: {member.name!r}") from exc
            if member.isdir():
                member_path.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                member_path.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is not None:
                    with src, open(member_path, "wb") as dst:
                        shutil.copyfileobj(src, dst, length=1024 * 256)
                    try:
                        os.chmod(member_path, member.mode & 0o755)
                    except OSError:
                        pass


def _locate_rizin_exe(dest_dir: Path) -> Optional[Path]:
    names = ("rizin.exe", "rizin") if sys.platform == "win32" else ("rizin", "rizin.exe")
    for nm in names:
        for p in sorted(dest_dir.rglob(nm)):
            if p.is_file():
                if sys.platform != "win32":
                    try:
                        os.chmod(p, p.stat().st_mode | stat.S_IXUSR)
                    except OSError:
                        pass
                return p.resolve()
    return None


def _check_installed_exe(exe: Path) -> dict[str, Any]:
    flags = 0x08000000 if sys.platform == "win32" else 0
    version = ""
    has_ghidra = False
    try:
        r = subprocess.run(
            [str(exe), "-v"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            creationflags=flags,
            timeout=10,
        )
        txt = (r.stdout or r.stderr or "").strip()
        version = next((ln.strip() for ln in txt.splitlines() if ln.strip()), "")[:120]
    except Exception:
        pass
    try:
        r2 = subprocess.run(
            [str(exe), "-N", "-q", "-e", "scr.interactive=false", "-e", "scr.color=0", "-c", "Lc", "--"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            creationflags=flags,
            timeout=12,
        )
        has_ghidra = "ghidra" in (r2.stdout or "").lower()
    except Exception:
        pass
    if not has_ghidra:
        root = exe.parent.parent if exe.parent.name.lower() == "bin" else exe.parent
        for pat in ("core_ghidra.dll", "core_ghidra.so", "core_ghidra.dylib"):
            if any(root.glob(f"lib/**/plugins/{pat}")):
                has_ghidra = True
                break
    return {"path": str(exe), "version": version, "has_ghidra": has_ghidra}


def _download_file(
    url: str,
    target: Path,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> None:
    if not url.startswith("https://github.com/rizinorg/"):
        raise ValueError(f"Разрешено скачивание только с https://github.com/rizinorg/: {url!r}")
    req = urllib.request.Request(url, headers={"User-Agent": "MCU-Reconstruction-IDE/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        total = int(resp.headers.get("Content-Length") or 0)
        done = 0
        with open(target, "wb") as fh:
            while True:
                if cancel_check and cancel_check():
                    raise RuntimeError("Скачивание отменено пользователем.")
                chunk = resp.read(1024 * 256)
                if not chunk:
                    break
                fh.write(chunk)
                done += len(chunk)
                if progress_cb:
                    progress_cb("download", done, total)


def install_rizin(
    dest_dir: Optional[Path] = None,
    *,
    with_ghidra: bool = True,
    save_config: bool = True,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> dict[str, Any]:
    """Скачивает и распаковывает Rizin (+ rz-ghidra на Windows) в каталог утилит."""
    artifact = select_artifact(with_ghidra=with_ghidra)
    target_dir = Path(dest_dir) if dest_dir else (get_default_tools_dir() / "rizin")
    target_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="mcu_rizin_dl_") as td:
        archive = Path(td) / artifact["name"]
        if progress_cb:
            progress_cb(f"Скачивание {artifact['name']}...", 0, 0)
        _download_file(artifact["url"], archive, progress_cb=progress_cb, cancel_check=cancel_check)

        if cancel_check and cancel_check():
            raise RuntimeError("Установка отменена пользователем.")

        if progress_cb:
            progress_cb("Распаковка архива...", 0, 0)
        if archive.name.endswith(".zip"):
            _safe_extract_zip(archive, target_dir)
        elif archive.name.endswith((".tar.xz", ".tar.gz", ".tgz")):
            _safe_extract_tar(archive, target_dir)
        else:
            raise RuntimeError(f"Неподдерживаемый формат архива: {archive.name}")

    exe = _locate_rizin_exe(target_dir)
    if exe is None:
        raise RuntimeError(f"После распаковки в {target_dir} не найден исполняемый файл rizin.")

    info = _check_installed_exe(exe)
    if save_config:
        config.set("custom_rizin_path", str(exe))

    note = ""
    if sys.platform.startswith("linux") and with_ghidra and not info["has_ghidra"]:
        note = (
            "На Linux статическая сборка Rizin не включает rz-ghidra. "
            "Для декомпилятора установите пакет rz-ghidra из дистрибутива или AppImage Cutter."
        )

    return {
        "success": True,
        "artifact": artifact["name"],
        "install_dir": str(target_dir.resolve()),
        "note": note,
        **info,
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Установщик Rizin + rz-ghidra для MCU Reconstruction IDE.")
    parser.add_argument("--dest", type=str, default="", help="Каталог установки (по умолчанию каталог утилит IDE)")
    parser.add_argument("--rizin-only", action="store_true", help="На Windows скачать только Rizin CLI (~12 МБ, без rz-ghidra)")
    parser.add_argument("--no-save-config", action="store_true", help="Не записывать путь в settings.json")
    parser.add_argument("--check", action="store_true", help="Только проверить наличие Rizin и rz-ghidra")
    args = parser.parse_args(argv)

    if args.check:
        from core.backends.rizin_backend import RizinBackend

        info = RizinBackend(custom_rizin_path=config.get("custom_rizin_path") or None).get_version_info()
        if info["installed"]:
            print(f"Rizin найден: {info['path']}")
            print(f"Версия:       {info['version'] or '(не определена)'}")
            print(f"rz-ghidra:    {'OK (доступен pdg)' if info['has_ghidra'] else 'НЕ найден'}")
            return 0
        print("Rizin не найден. Запустите: python tools/install_rizin.py")
        return 1

    last_pct = -1

    def _on_prog(stage: str, done: int, total: int) -> None:
        nonlocal last_pct
        if stage == "download" and total > 0:
            pct = int(done * 100 / total)
            if pct >= last_pct + 5 or pct == 100:
                last_pct = pct
                print(f"\r  Загрузка: {pct:3d}% ({done / (1024 * 1024):.1f} / {total / (1024 * 1024):.1f} МБ)", end="", flush=True)
                if pct == 100:
                    print()
        elif stage != "download":
            print(f"  {stage}")

    try:
        art = select_artifact(with_ghidra=not args.rizin_only)
        print(f"Установка: {art['desc']}")
        res = install_rizin(
            dest_dir=Path(args.dest) if args.dest else None,
            with_ghidra=not args.rizin_only,
            save_config=not args.no_save_config,
            progress_cb=_on_prog,
        )
        print(f"\nГотово! Rizin установлен: {res['path']}")
        print(f"Версия:    {res['version'] or '(не определена)'}")
        print(f"rz-ghidra: {'OK (декомпилятор pdg готов)' if res['has_ghidra'] else 'не найден'}")
        if res.get("note"):
            print(f"Примечание: {res['note']}")
        if not args.no_save_config:
            print("Путь сохранён в settings.json (custom_rizin_path).")
        return 0
    except (RuntimeError, ValueError, urllib.error.URLError, OSError) as exc:
        print(f"\nОшибка установки Rizin: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
