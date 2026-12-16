"""
Модуль автообнаружения кросс-компиляторов и утилит AVR Toolchain (avr-gcc, avr-as, avr-objdump, avrdude, simavr).
Ищет утилиты в системном PATH, каталогах Arduino15 (Windows/Linux/macOS), PlatformIO, WinAVR
и пользовательских путях. Результаты кэшируются в памяти; каталоги сканируются один раз за вызов.
"""

from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent

_TOOLS_CACHE: Dict[Tuple[str, str, str], "ToolchainPaths"] = {}


@dataclass
class ToolchainPaths:
    """Пути к обнаруженным бинарникам AVR Toolchain."""
    avr_gcc: Optional[Path] = None
    avr_gpp: Optional[Path] = None
    avr_as: Optional[Path] = None
    avr_objdump: Optional[Path] = None
    avr_objcopy: Optional[Path] = None
    avr_ld: Optional[Path] = None
    avrdude: Optional[Path] = None
    avrdude_conf: Optional[Path] = None
    simavr: Optional[Path] = None

    def is_avr_complete(self) -> bool:
        """Проверка наличия минимального набора для дизассемблирования и сборки."""
        return all([
            self.avr_gcc is not None or self.avr_ld is not None,
            self.avr_as is not None,
            self.avr_objdump is not None,
            self.avr_objcopy is not None,
        ])


def _normalize_opt_path(value: Optional[Union[str, Path]]) -> str:
    if not value:
        return ""
    raw = str(value).strip()
    if not raw:
        return ""
    try:
        return str(Path(raw).expanduser().resolve())
    except OSError:
        return raw


def _is_executable_file(path: Path) -> bool:
    if not path.is_file():
        return False
    if os.name == "nt":
        return True
    return os.access(path, os.X_OK)


def _dedupe_dirs(dirs: List[Path]) -> List[Path]:
    seen: set[str] = set()
    unique: List[Path] = []
    for d in dirs:
        try:
            resolved = d.resolve()
        except OSError:
            continue
        if not resolved.is_dir():
            continue
        key = str(resolved).lower() if os.name == "nt" else str(resolved)
        if key not in seen:
            seen.add(key)
            unique.append(resolved)
    return unique


def _get_extra_search_dirs(custom_bin_dir: Optional[Union[str, Path]] = None) -> List[Path]:
    """Формирует дедуплицированный список каталогов поиска (Arduino15, PlatformIO, WinAVR)."""
    extra_dirs: List[Path] = []

    if custom_bin_dir:
        extra_dirs.append(Path(custom_bin_dir).expanduser())

    if os.name == "nt":
        local_appdata = os.environ.get("LOCALAPPDATA", "")
        if local_appdata:
            arduino_pkg = Path(local_appdata) / "Arduino15" / "packages"
            if arduino_pkg.is_dir():
                for pattern in (
                    "*/tools/avr-gcc/*/bin",
                    "*/tools/avrdude/*/bin",
                    "*/avr/bin",
                ):
                    extra_dirs.extend(sorted(arduino_pkg.glob(pattern), reverse=True))

        user_profile = os.environ.get("USERPROFILE", "")
        if user_profile:
            pio_pkg = Path(user_profile) / ".platformio" / "packages"
            if pio_pkg.is_dir():
                for pattern in ("toolchain-atmelavr*/bin", "tool-avrdude*/bin"):
                    extra_dirs.extend(sorted(pio_pkg.glob(pattern), reverse=True))

        prog_files_x86 = os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)")
        prog_files = os.environ.get("ProgramFiles", "C:\\Program Files")
        extra_dirs.extend([
            Path("C:/WinAVR/bin"),
            Path(prog_files_x86) / "Arduino" / "hardware" / "tools" / "avr" / "bin",
            Path(prog_files) / "Arduino" / "hardware" / "tools" / "avr" / "bin",
        ])
    else:
        home = Path.home()
        arduino_roots = [home / ".arduino15" / "packages"]
        if sys.platform == "darwin":
            arduino_roots.insert(0, home / "Library" / "Arduino15" / "packages")
            extra_dirs.extend([Path("/opt/homebrew/bin"), Path("/usr/local/bin")])

        for arduino_pkg in arduino_roots:
            if arduino_pkg.is_dir():
                for pattern in (
                    "*/tools/avr-gcc/*/bin",
                    "*/tools/avrdude/*/bin",
                    "*/avr/bin",
                ):
                    extra_dirs.extend(sorted(arduino_pkg.glob(pattern), reverse=True))

        pio_pkg = home / ".platformio" / "packages"
        if pio_pkg.is_dir():
            for pattern in ("toolchain-atmelavr*/bin", "tool-avrdude*/bin"):
                extra_dirs.extend(sorted(pio_pkg.glob(pattern), reverse=True))

    return _dedupe_dirs(extra_dirs)


def _binary_filename(tool_name: str) -> str:
    if os.name == "nt" and not tool_name.lower().endswith(".exe"):
        return f"{tool_name}.exe"
    return tool_name


def _resolve_custom_executable(
    tool_name: str,
    custom_path: Optional[Union[str, Path]],
) -> Optional[Path]:
    """Разрешает явный путь к бинарнику или каталогу, содержащему бинарник."""
    if not custom_path:
        return None
    raw = str(custom_path).strip()
    if not raw:
        return None
    p = Path(raw).expanduser()
    if _is_executable_file(p):
        return p.resolve()
    if p.is_dir():
        candidate = p / _binary_filename(tool_name)
        if _is_executable_file(candidate):
            return candidate.resolve()
    return None


def _find_tool_in_dirs(
    tool_name: str,
    custom_bin_dir: Optional[Union[str, Path]],
    extra_dirs: List[Path],
) -> Optional[Path]:
    binary_name = _binary_filename(tool_name)

    if custom_bin_dir:
        c_path = Path(custom_bin_dir).expanduser() / binary_name
        if _is_executable_file(c_path):
            return c_path.resolve()

    found = shutil.which(tool_name)
    if found:
        fp = Path(found)
        if _is_executable_file(fp):
            return fp.resolve()

    for d in extra_dirs:
        candidate = d / binary_name
        if _is_executable_file(candidate):
            return candidate.resolve()

    return None


def find_tool(tool_name: str, custom_bin_dir: Optional[Union[str, Path]] = None) -> Optional[Path]:
    """Ищет конкретную утилиту по имени (например, 'avr-gcc', 'avrdude')."""
    binary_name = _binary_filename(tool_name)

    if custom_bin_dir:
        c_path = Path(custom_bin_dir).expanduser() / binary_name
        if _is_executable_file(c_path):
            return c_path.resolve()

    found = shutil.which(tool_name)
    if found:
        fp = Path(found)
        if _is_executable_file(fp):
            return fp.resolve()

    for d in _get_extra_search_dirs(custom_bin_dir):
        candidate = d / binary_name
        if _is_executable_file(candidate):
            return candidate.resolve()

    return None


class ToolchainFinder:
    """Инструмент поиска и кэширования исполняемых файлов компиляторов и прошивальщиков."""

    @classmethod
    def clear_cache(cls) -> None:
        """Сбрасывает кэш обнаруженных утилит."""
        _TOOLS_CACHE.clear()

    @classmethod
    def find_tool(cls, tool_name: str, custom_bin_dir: Optional[Union[str, Path]] = None) -> Optional[Path]:
        return find_tool(tool_name, custom_bin_dir)

    @classmethod
    def find_all_tools(
        cls,
        custom_bin_dir: Optional[Union[str, Path]] = None,
        custom_avrdude_path: Optional[Union[str, Path]] = None,
        custom_simavr_path: Optional[Union[str, Path]] = None,
        force_refresh: bool = False,
    ) -> ToolchainPaths:
        """Ищет все доступные утилиты AVR в системе (с кэшированием и единым обходом каталогов)."""
        cache_key = (
            _normalize_opt_path(custom_bin_dir),
            _normalize_opt_path(custom_avrdude_path),
            _normalize_opt_path(custom_simavr_path),
        )
        if not force_refresh and cache_key in _TOOLS_CACHE:
            cached = _TOOLS_CACHE[cache_key]
            return ToolchainPaths(**vars(cached))

        extra_dirs = _get_extra_search_dirs(custom_bin_dir)
        paths = ToolchainPaths()
        paths.avr_gcc = _find_tool_in_dirs("avr-gcc", custom_bin_dir, extra_dirs)
        paths.avr_gpp = _find_tool_in_dirs("avr-g++", custom_bin_dir, extra_dirs)
        paths.avr_as = _find_tool_in_dirs("avr-as", custom_bin_dir, extra_dirs)
        paths.avr_objdump = _find_tool_in_dirs("avr-objdump", custom_bin_dir, extra_dirs)
        paths.avr_objcopy = _find_tool_in_dirs("avr-objcopy", custom_bin_dir, extra_dirs)
        paths.avr_ld = _find_tool_in_dirs("avr-ld", custom_bin_dir, extra_dirs)

        paths.avrdude = (
            _resolve_custom_executable("avrdude", custom_avrdude_path)
            or _find_tool_in_dirs("avrdude", custom_bin_dir, extra_dirs)
        )
        paths.simavr = (
            _resolve_custom_executable("simavr", custom_simavr_path)
            or _find_tool_in_dirs("simavr", custom_bin_dir, extra_dirs)
        )

        if paths.avrdude:
            parent_dir = paths.avrdude.parent
            for candidate_conf in (
                parent_dir / "avrdude.conf",
                parent_dir / ".." / "etc" / "avrdude.conf",
                parent_dir / ".." / "avrdude.conf",
                Path("/etc/avrdude.conf"),
                Path("/usr/local/etc/avrdude.conf"),
                Path("/opt/homebrew/etc/avrdude.conf"),
            ):
                if candidate_conf.is_file():
                    paths.avrdude_conf = candidate_conf.resolve()
                    break

        _TOOLS_CACHE[cache_key] = ToolchainPaths(**vars(paths))
        return paths


def check_avr_toolchain(
    custom_bin_dir: Optional[Union[str, Path]] = None,
    custom_avrdude_path: Optional[Union[str, Path]] = None,
    custom_simavr_path: Optional[Union[str, Path]] = None,
    force_refresh: bool = False,
) -> ToolchainPaths:
    return ToolchainFinder.find_all_tools(
        custom_bin_dir=custom_bin_dir,
        custom_avrdude_path=custom_avrdude_path,
        custom_simavr_path=custom_simavr_path,
        force_refresh=force_refresh,
    )


def find_avr_toolchain(
    custom_bin_dir: Optional[Union[str, Path]] = None,
    custom_avrdude_path: Optional[Union[str, Path]] = None,
    custom_simavr_path: Optional[Union[str, Path]] = None,
    force_refresh: bool = False,
) -> ToolchainPaths:
    return ToolchainFinder.find_all_tools(
        custom_bin_dir=custom_bin_dir,
        custom_avrdude_path=custom_avrdude_path,
        custom_simavr_path=custom_simavr_path,
        force_refresh=force_refresh,
    )
