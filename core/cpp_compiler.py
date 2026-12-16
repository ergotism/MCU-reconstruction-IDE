# core/cpp_compiler.py
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.toolchain_finder import find_tool
from core.mcu_profiles import MCU_PROFILES


class CppCompiler:
    def __init__(self, custom_bin_dir: str | Path | None = None):
        self.custom_bin_dir = custom_bin_dir
        self.gcc_path = find_tool("avr-gcc", custom_bin_dir)
        self.gpp_path = find_tool("avr-g++", custom_bin_dir)

    def check_tools(self) -> bool:
        return self.gcc_path is not None or self.gpp_path is not None

    def compile_cpp(
        self,
        cpp_code: str,
        output_hex: Path,
        mcu_type: str = "atmega328p",
        f_cpu: int = 16000000,
    ) -> dict:
        if not self.check_tools():
            return {"success": False, "error": "avr-gcc / avr-g++ не найден в системе."}

        compiler = self.gpp_path or self.gcc_path
        profile = MCU_PROFILES.get(mcu_type, {})
        # Используем gcc_mcu (atmega328p), а не avrdude_part (m328p)
        gcc_mcu_name = profile.get("gcc_mcu", mcu_type)

        output_hex = Path(output_hex).resolve()
        output_hex.parent.mkdir(parents=True, exist_ok=True)

        with tempfile.TemporaryDirectory() as tmp_dir:
            src_file = Path(tmp_dir) / "reconstructed.cpp"
            elf_file = Path(tmp_dir) / "output.elf"

            src_file.write_text(cpp_code, encoding="utf-8")

            cmd_compile = [
                compiler,
                f"-mmcu={gcc_mcu_name}",
                f"-DF_CPU={f_cpu}UL",
                "-Os",
                "-Wall",
                "-std=c++14",
                "-o", str(elf_file),
                str(src_file),
            ]

            flags = 0x08000000 if sys.platform == "win32" else 0
            res = subprocess.run(
                cmd_compile,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                creationflags=flags,
                timeout=30,
            )

            if res.returncode != 0:
                return {
                    "success": False,
                    "stage": "compilation",
                    "error": res.stderr.strip(),
                }

            objcopy = find_tool("avr-objcopy", self.custom_bin_dir)
            if not objcopy:
                return {"success": False, "error": "avr-objcopy не найден."}

            cmd_copy = [
                objcopy,
                "-O", "ihex",
                "-R", ".eeprom",
                str(elf_file),
                str(output_hex),
            ]
            res_copy = subprocess.run(
                cmd_copy,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                creationflags=flags,
            )
            if res_copy.returncode != 0:
                return {"success": False, "error": res_copy.stderr.strip()}

        return {"success": True, "hex_path": output_hex}