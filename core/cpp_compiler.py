# core/cpp_compiler.py
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.mcu_profiles import MCU_PROFILES
from core.toolchain_finder import ToolchainPaths, find_tool

_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*([<"])([^>"]+)[>"]', re.IGNORECASE)
_FORBIDDEN_PP_RE = re.compile(r"^\s*#\s*(?:include_next|embed)\b", re.IGNORECASE)
_WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:[\\/]")
_INLINE_ASM_INC_RE = re.compile(r'(?:^|["\s;])\.(?:incbin|include)\b', re.IGNORECASE)
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_RIZIN_DOTTED_SYMBOL_RE = re.compile(r"\b(fcn|sym|sub|loc|int)\.([0-9a-fA-F]{4,})\b")
_UNDEFINED_TYPE_RE = re.compile(r"\bundefined([1248]?)\b")

_COMPILE_TIMEOUT_SEC = 30
_OBJCOPY_TIMEOUT_SEC = 30


def normalize_cpp_identifiers(cpp_code: str) -> tuple[str, list[str]]:
    """Repairs common non-C identifiers emitted from Rizin/Ghidra pseudocode.

    This is a syntax-only compatibility pass: it does not infer function behavior.
    """
    source = str(cpp_code or "")
    notes: list[str] = []

    def replace_dotted_symbol(match: re.Match[str]) -> str:
        prefix, address = match.groups()
        notes.append(f"{match.group(0)} → {prefix}_{address}")
        return f"{prefix}_{address}"

    source = _RIZIN_DOTTED_SYMBOL_RE.sub(replace_dotted_symbol, source)

    undefined_types: set[str] = set()

    def replace_undefined_type(match: re.Match[str]) -> str:
        suffix = match.group(1)
        mapped = {"1": "uint8_t", "2": "uint16_t", "4": "uint32_t", "8": "uint64_t"}.get(suffix, "uint8_t")
        undefined_types.add(suffix or "unknown")
        return mapped

    source = _UNDEFINED_TYPE_RE.sub(replace_undefined_type, source)
    if undefined_types:
        if "#include <stdint.h>" not in source and "#include <cstdint>" not in source:
            source = "#include <stdint.h>\n" + source
        notes.append(
            "Все встретившиеся псевдотипы undefined заменены по ширине (undefined→uint8_t, "
            "undefined2→uint16_t и т. д.), включая указатели и приведения. Это лишь синтаксическая "
            "эвристика: проверьте ширину, знаковость, указательную арифметику и адресную модель вручную."
        )
    return source, notes


def check_cpp_safety(cpp_code: str) -> str | None:
    """
    Базовая статическая проверка C/C++ перед передачей в локальный компилятор.
    Блокирует #include с абсолютными путями / '..', #include_next, #embed и .incbin/.include.
    Учитывает склейку строк через '\\' и многострочные блоки inline-asm.
    """
    # Склеиваем backslash-newline (фаза 2 препроцессора C/C++)
    logical_code = cpp_code.replace("\r\n", "\n").replace("\\\n", "")
    # Удаляем блочные комментарии /* ... */, сохраняя переводы строк
    stripped_code = _BLOCK_COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), logical_code)
    has_asm = bool(re.search(r"\b(?:__asm__|__asm|asm)\b", stripped_code))

    for lineno, line in enumerate(stripped_code.splitlines(), start=1):
        code_part = line.split("//", 1)[0]
        if _FORBIDDEN_PP_RE.match(code_part):
            return (
                f"Строка {lineno}: директива #include_next / #embed запрещена "
                "при компиляции недоверенного кода."
            )

        m_inc = _INCLUDE_RE.match(code_part)
        if m_inc:
            inc_path = m_inc.group(2).strip()
            normalized = inc_path.replace("\\", "/")
            if (
                not inc_path
                or normalized.startswith("/")
                or normalized.startswith("~")
                or _WINDOWS_DRIVE_RE.match(inc_path)
                or ".." in normalized.split("/")
                or "\x00" in inc_path
            ):
                return (
                    f"Строка {lineno}: небезопасный путь в #include ({inc_path!r}). "
                    "Абсолютные пути и '..' запрещены."
                )

        if has_asm and _INLINE_ASM_INC_RE.search(code_part):
            return (
                f"Строка {lineno}: .incbin / .include внутри inline-ассемблера запрещены."
            )

    return None


class CppCompiler:
    def __init__(
        self,
        custom_bin_dir: str | Path | None = None,
        toolchain: ToolchainPaths | None = None,
    ):
        self.custom_bin_dir = custom_bin_dir
        self.toolchain = toolchain
        if toolchain is not None and not custom_bin_dir:
            self.gcc_path = toolchain.avr_gcc
            self.gpp_path = toolchain.avr_gpp
            self.objcopy_path = toolchain.avr_objcopy
        else:
            self.gcc_path = find_tool("avr-gcc", custom_bin_dir)
            self.gpp_path = find_tool("avr-g++", custom_bin_dir)
            self.objcopy_path = find_tool("avr-objcopy", custom_bin_dir)

    def check_tools(self) -> bool:
        return self.gcc_path is not None or self.gpp_path is not None

    def compile_cpp(
        self,
        cpp_code: str,
        output_hex: Path,
        mcu_type: str = "atmega328p",
        f_cpu: int | None = None,
    ) -> dict:
        safety_err = check_cpp_safety(cpp_code)
        if safety_err:
            return {"success": False, "stage": "security_check", "error": safety_err}
        cpp_code, normalization_notes = normalize_cpp_identifiers(cpp_code)

        if not self.check_tools():
            return {"success": False, "error": "avr-gcc / avr-g++ не найден в системе."}

        compiler = self.gpp_path or self.gcc_path
        profile = MCU_PROFILES.get(mcu_type, {})
        # Используем gcc_mcu (atmega328p), а не avrdude_part (m328p)
        gcc_mcu_name = profile.get("gcc_mcu", mcu_type)
        effective_f_cpu = int(profile.get("f_cpu", 16_000_000) if f_cpu is None else f_cpu)
        if effective_f_cpu <= 0:
            return {"success": False, "error": f"Некорректная частота F_CPU: {effective_f_cpu}."}

        output_hex = Path(output_hex).resolve()
        output_hex.parent.mkdir(parents=True, exist_ok=True)
        flags = 0x08000000 if sys.platform == "win32" else 0

        with tempfile.TemporaryDirectory() as tmp_dir:
            src_file = Path(tmp_dir) / "reconstructed.cpp"
            elf_file = Path(tmp_dir) / "output.elf"

            src_file.write_text(cpp_code, encoding="utf-8")

            cmd_compile = [
                str(compiler),
                f"-mmcu={gcc_mcu_name}",
                f"-DF_CPU={effective_f_cpu}UL",
                "-Os",
                "-Wall",
                "-std=c++14",
                "-o", str(elf_file),
                str(src_file),
            ]

            try:
                res = subprocess.run(
                    cmd_compile,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    errors="replace",
                    creationflags=flags,
                    timeout=_COMPILE_TIMEOUT_SEC,
                )
            except subprocess.TimeoutExpired:
                return {
                    "success": False,
                    "stage": "compilation",
                    "error": f"Компиляция превысила таймаут ({_COMPILE_TIMEOUT_SEC} с).",
                }
            except OSError as exc:
                return {
                    "success": False,
                    "stage": "compilation",
                    "error": f"Не удалось запустить компилятор: {exc}",
                }

            if res.returncode != 0:
                return {
                    "success": False,
                    "stage": "compilation",
                    "error": res.stderr.strip(),
                    "normalized_source": cpp_code,
                    "normalization_notes": normalization_notes,
                }

            objcopy = self.objcopy_path or find_tool("avr-objcopy", self.custom_bin_dir)
            if not objcopy:
                return {"success": False, "error": "avr-objcopy не найден."}

            cmd_copy = [
                str(objcopy),
                "-O", "ihex",
                "-R", ".eeprom",
                str(elf_file),
                str(output_hex),
            ]
            try:
                res_copy = subprocess.run(
                    cmd_copy,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    errors="replace",
                    creationflags=flags,
                    timeout=_OBJCOPY_TIMEOUT_SEC,
                )
            except subprocess.TimeoutExpired:
                return {
                    "success": False,
                    "stage": "objcopy",
                    "error": f"avr-objcopy превысил таймаут ({_OBJCOPY_TIMEOUT_SEC} с).",
                }
            except OSError as exc:
                return {
                    "success": False,
                    "stage": "objcopy",
                    "error": f"Не удалось запустить avr-objcopy: {exc}",
                }

            if res_copy.returncode != 0:
                return {"success": False, "stage": "objcopy", "error": res_copy.stderr.strip()}

        return {
            "success": True,
            "hex_path": output_hex,
            "normalized_source": cpp_code,
            "normalization_notes": normalization_notes,
        }

    def check_syntax(
        self,
        cpp_code: str,
        mcu_type: str = "atmega328p",
        f_cpu: int | None = None,
    ) -> dict:
        """Быстрая проверка синтаксиса и предупреждений через avr-g++ -fsyntax-only."""
        safety_err = check_cpp_safety(cpp_code)
        if safety_err:
            return {"success": False, "stage": "security_check", "error": safety_err, "diagnostics": []}
        cpp_code, normalization_notes = normalize_cpp_identifiers(cpp_code)

        if not self.check_tools():
            return {
                "success": False,
                "stage": "tools",
                "error": "avr-gcc / avr-g++ не найден в системе.",
                "diagnostics": [],
            }

        compiler = self.gpp_path or self.gcc_path
        profile = MCU_PROFILES.get(mcu_type, {})
        gcc_mcu_name = profile.get("gcc_mcu", mcu_type)
        effective_f_cpu = int(profile.get("f_cpu", 16_000_000) if f_cpu is None else f_cpu)
        if effective_f_cpu <= 0:
            return {"success": False, "stage": "config", "error": f"Некорректная F_CPU: {effective_f_cpu}.", "diagnostics": []}

        flags = 0x08000000 if sys.platform == "win32" else 0
        with tempfile.TemporaryDirectory() as tmp_dir:
            src_file = Path(tmp_dir) / "reconstructed.cpp"
            src_file.write_text(cpp_code, encoding="utf-8")
            cmd = [
                str(compiler),
                "-fsyntax-only",
                f"-mmcu={gcc_mcu_name}",
                f"-DF_CPU={effective_f_cpu}UL",
                "-Wall",
                "-Wextra",
                "-std=c++14",
                str(src_file),
            ]
            try:
                res = subprocess.run(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    errors="replace",
                    creationflags=flags,
                    timeout=_COMPILE_TIMEOUT_SEC,
                )
            except subprocess.TimeoutExpired:
                return {"success": False, "stage": "syntax", "error": "Таймаут проверки синтаксиса.", "diagnostics": []}
            except OSError as exc:
                return {"success": False, "stage": "syntax", "error": str(exc), "diagnostics": []}

        raw_err = (res.stderr or "").strip()
        diag_lines: list[dict] = []
        pat = re.compile(r"reconstructed\.cpp:(\d+):(\d+):\s*(warning|error|fatal error|note):\s*(.*)")
        for ln in raw_err.splitlines():
            m = pat.search(ln)
            if m:
                diag_lines.append({
                    "line": int(m.group(1)),
                    "column": int(m.group(2)),
                    "severity": m.group(3),
                    "message": m.group(4).strip(),
                })
        return {
            "success": res.returncode == 0,
            "stage": "syntax",
            "output": raw_err,
            "diagnostics": diag_lines,
            "warnings": sum(1 for d in diag_lines if d["severity"] == "warning"),
            "errors": sum(1 for d in diag_lines if "error" in d["severity"]),
            "normalized_source": cpp_code,
            "normalization_notes": normalization_notes,
        }
