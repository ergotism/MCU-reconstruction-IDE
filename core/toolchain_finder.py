"""
Модуль автообнаружения кросс-компиляторов и утилит AVR Toolchain (avr-gcc, avr-as, avr-objdump, avrdude).
Ищет утилиты в системном PATH, каталогах Arduino15, PlatformIO, WinAVR, Linux /usr/bin и пользовательском каталоге.
"""

import sys
import os
import shutil
from pathlib import Path
from dataclasses import dataclass
from typing import Optional, List, Union

_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent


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
            self.avr_gcc is not None,
            self.avr_as is not None,
            self.avr_objdump is not None,
            self.avr_objcopy is not None,
        ])


def _get_extra_search_dirs(custom_bin_dir: Optional[Union[str, Path]] = None) -> List[Path]:
    """Формирует расширенный список каталогов поиска в Arduino15, PlatformIO и WinAVR."""
    extra_dirs: List[Path] = []

    # 1. Пользовательский путь имеет наивысший приоритет
    if custom_bin_dir:
        p_custom = Path(custom_bin_dir)
        if p_custom.exists() and p_custom.is_dir():
            extra_dirs.append(p_custom.resolve())

    # 2. Стандартные пути для Windows
    if os.name == "nt":
        local_appdata = os.environ.get("LOCALAPPDATA", "")
        if local_appdata:
            arduino_pkg = Path(local_appdata) / "Arduino15" / "packages"
            if arduino_pkg.exists():
                # Поиск avr-gcc в tools/avr-gcc/<version>/bin
                for p in arduino_pkg.glob("**/tools/avr-gcc/**/bin"):
                    extra_dirs.append(p)
                for p in arduino_pkg.glob("**/avr-gcc/**/bin"):
                    extra_dirs.append(p)
                for p in arduino_pkg.glob("**/tools/avrdude/**/bin"):
                    extra_dirs.append(p)
                for p in arduino_pkg.glob("**/avr/bin"):
                    extra_dirs.append(p)

        user_profile = os.environ.get("USERPROFILE", "")
        if user_profile:
            pio_pkg = Path(user_profile) / ".platformio" / "packages"
            if pio_pkg.exists():
                for p in pio_pkg.glob("**/toolchain-atmelavr/bin"):
                    extra_dirs.append(p)
                for p in pio_pkg.glob("**/tool-avrdude/bin"):
                    extra_dirs.append(p)

        prog_files = os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)")
        extra_dirs.append(Path("C:/WinAVR/bin"))
        extra_dirs.append(Path(prog_files) / "Arduino" / "hardware" / "tools" / "avr" / "bin")
        extra_dirs.append(Path("C:/Program Files/Arduino/hardware/tools/avr/bin"))
    else:
        # Linux / macOS
        home = Path.home()
        arduino_pkg = home / ".arduino15" / "packages"
        if arduino_pkg.exists():
            for p in arduino_pkg.glob("**/tools/avr-gcc/**/bin"):
                extra_dirs.append(p)
            for p in arduino_pkg.glob("**/tools/avrdude/**/bin"):
                extra_dirs.append(p)
            for p in arduino_pkg.glob("**/avr/bin"):
                extra_dirs.append(p)

    return extra_dirs


def find_tool(tool_name: str, custom_bin_dir: Optional[Union[str, Path]] = None) -> Optional[Path]:
    """Ищет конкретную утилиту по имени (например, 'avr-gcc', 'avrdude')."""
    ext = ".exe" if os.name == "nt" else ""
    binary_name = f"{tool_name}{ext}" if not tool_name.endswith(ext) else tool_name

    # 1. Поиск в пользовательском каталоге
    if custom_bin_dir:
        c_path = Path(custom_bin_dir) / binary_name
        if c_path.is_file():
            return c_path.resolve()

    # 2. Поиск в системном PATH
    found = shutil.which(tool_name)
    if found:
        return Path(found).resolve()

    # 3. Поиск в расширенных путях Arduino15 / PlatformIO / WinAVR
    for d in _get_extra_search_dirs(custom_bin_dir):
        candidate = d / binary_name
        if candidate.is_file():
            return candidate.resolve()

    return None


class ToolchainFinder:
    """Инструмент поиска и валидации исполняемых файлов компиляторов и прошивальщиков."""

    @classmethod
    def find_tool(cls, tool_name: str, custom_bin_dir: Optional[Union[str, Path]] = None) -> Optional[Path]:
        return find_tool(tool_name, custom_bin_dir)

    @classmethod
    def find_all_tools(cls, custom_bin_dir: Optional[Union[str, Path]] = None) -> ToolchainPaths:
        """Ищет все доступные утилиты AVR в системе."""
        paths = ToolchainPaths()
        paths.avr_gcc = find_tool("avr-gcc", custom_bin_dir)
        paths.avr_gpp = find_tool("avr-g++", custom_bin_dir)
        paths.avr_as = find_tool("avr-as", custom_bin_dir)
        paths.avr_objdump = find_tool("avr-objdump", custom_bin_dir)
        paths.avr_objcopy = find_tool("avr-objcopy", custom_bin_dir)
        paths.avr_ld = find_tool("avr-ld", custom_bin_dir)
        paths.avrdude = find_tool("avrdude", custom_bin_dir)
        paths.simavr = find_tool("simavr", custom_bin_dir)

        # Автопоиск конфигурации avrdude.conf
        if paths.avrdude:
            parent_dir = paths.avrdude.parent
            for candidate_conf in [
                parent_dir / "avrdude.conf",
                parent_dir / ".." / "etc" / "avrdude.conf",
                parent_dir / ".." / "avrdude.conf",
                Path("/etc/avrdude.conf"),
                Path("/usr/local/etc/avrdude.conf"),
            ]:
                if candidate_conf.is_file():
                    paths.avrdude_conf = candidate_conf.resolve()
                    break

        return paths


def check_avr_toolchain(custom_bin_dir: Optional[Union[str, Path]] = None) -> ToolchainPaths:
    return ToolchainFinder.find_all_tools(custom_bin_dir)


def find_avr_toolchain(custom_bin_dir: Optional[Union[str, Path]] = None) -> ToolchainPaths:
    return ToolchainFinder.find_all_tools(custom_bin_dir)