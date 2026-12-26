# core/cpp_compiler.py
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.hex_utils import load_intel_hex
from core.mcu_profiles import MCU_PROFILES
from core.toolchain_finder import ToolchainPaths, find_tool

_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*([<"])([^>"]+)[>"]', re.IGNORECASE)
_FORBIDDEN_PP_RE = re.compile(r"^\s*#\s*(?:include_next|embed)\b", re.IGNORECASE)
_WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:[\\/]")
_INLINE_ASM_INC_RE = re.compile(r'(?:^|["\s;])\.(?:incbin|include)\b', re.IGNORECASE)
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_RIZIN_DOTTED_SYMBOL_RE = re.compile(r"\b(fcn|sym|sub|loc|int)\.([0-9a-fA-F]{4,})\b")
_UNDEFINED_TYPE_RE = re.compile(r"\bundefined([1248]?)\b")
_HEADER_TRACE_RE = re.compile(r"^\.+ (.+)$")
_ASM_TOKEN_RE = re.compile(
    r"/\*.*?\*/"                  # блочный комментарий
    r"|;[^\n]*"                   # комментарий AVR gas
    r"|^[ \t]*#[^\n]*"             # комментарий '#' в начале строки
    r'|"(?:\\.|[^"\\])*"'           # строка
    r"|'(?:\\.|[^\n])",             # символьная константа
    re.DOTALL | re.MULTILINE,
)
# Читают посторонние файлы или позволяют собрать имя такой директивы из частей.
_FORBIDDEN_ASM_DIRECTIVE_RE = re.compile(
    r"^(?:\s*[A-Za-z_.0-9]+:)*\s*\.(include|incbin|macro|irp|irpc|altmacro|mri)\b",
    re.IGNORECASE,
)

_COMPILE_TIMEOUT_SEC = 30
_OBJCOPY_TIMEOUT_SEC = 30


def parse_avr_static_sram(objdump_headers: str) -> int | None:
    """Count allocated AVR .data/.bss/.noinit in ELF section headers.

    This is only static allocation; runtime stack and heap growth cannot be
    inferred from ELF section sizes. Missing section headers mean unknown,
    not zero. We do not confuse flash-resident PROGMEM with SRAM usage.
    """
    sections: dict[str, int] = {}
    for line in objdump_headers.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0].isdigit() and parts[1] in {".data", ".bss", ".noinit"}:
            try:
                sections[parts[1]] = int(parts[2], 16)
            except ValueError:
                return None
    return sum(sections.values()) if sections else None


def parse_avr_static_sram_end(objdump_headers: str) -> int | None:
    """Exclusive physical AVR SRAM address of the highest allocated RAM section.

    AVR ELF uses a 0x800000 data-space offset. This is not heap usage.
    """
    ends = []
    for line in objdump_headers.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0].isdigit() and parts[1] in {".data", ".bss", ".noinit"}:
            try:
                size, vma = int(parts[2], 16), int(parts[3], 16)
            except ValueError:
                return None
            if size and not 0x800000 <= vma <= 0x80ffff:
                return None
            if size:
                ends.append(vma + size - 0x800000)
    return max(ends, default=None)


BUILD_INFO_SUFFIX = ".build.json"


def build_info_path(hex_path: str | Path) -> Path:
    hex_path = Path(hex_path)
    return hex_path.with_name(hex_path.name + BUILD_INFO_SUFFIX)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def stale_build_reason(hex_path: str | Path, source: str | None = None, *,
                       mcu_type: str | None = None, f_cpu: int | None = None) -> str | None:
    """Reject a build stale against the edited source, selected MCU or clock.

    The manifest attests the input to *this compilation*, not that an old
    generated source was re-emitted after a generator update. GUI callers must
    pass a nonempty editor source; offline callers may inspect HEX alone.
    """
    hex_path = Path(hex_path)
    if not hex_path.is_file():
        return "HEX ещё не собран. Скомпилируйте C++."
    try:
        info = json.loads(build_info_path(hex_path).read_text(encoding="utf-8"))
        status = info["status"]
    except (OSError, ValueError, KeyError, TypeError):
        return "Неизвестно, из какого кода собран HEX. Скомпилируйте C++ заново."
    if status != "ok":
        return "Последняя сборка C++ завершилась ошибкой: HEX относится к старой версии кода."
    if info.get("hex_sha256") != hashlib.sha256(hex_path.read_bytes()).hexdigest():
        return "HEX изменён после сборки. Скомпилируйте C++ заново."
    if source is not None and info.get("source_sha256") != _sha256_text(source):
        return "Код C++ изменён после сборки. Скомпилируйте его заново."
    if mcu_type is not None:
        expected_mcu = MCU_PROFILES.get(mcu_type, {}).get("gcc_mcu", mcu_type)
        if info.get("mcu") != expected_mcu:
            return "Выбран другой MCU после сборки HEX. Скомпилируйте C++ заново."
    if f_cpu is not None:
        if type(f_cpu) is not int or f_cpu <= 0 or info.get("f_cpu") != f_cpu:
            return "Частота MCU изменилась после сборки HEX. Скомпилируйте C++ заново."
    return None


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


def find_forbidden_asm_directive(asm_text: str) -> str | None:
    """Ищет в итоговом ассемблере директивы, способные прочитать посторонний файл.

    Проверяется вывод компилятора, поэтому склейка строк и макросы C не помогают
    обойти проверку.
    """
    def blank(match: re.Match[str]) -> str:
        token = match.group(0)
        return '""' if token[0] in "\"'" else " "

    cleaned = _ASM_TOKEN_RE.sub(blank, str(asm_text or ""))
    for statement in re.split(r"[\n$]", cleaned):
        match = _FORBIDDEN_ASM_DIRECTIVE_RE.match(statement)
        if match:
            return "." + match.group(1).lower()
    return None


def _strip_include_trace(stderr: str) -> str:
    """Убирает из stderr служебный вывод `-H`, оставляя диагностику."""
    lines = []
    for line in str(stderr or "").splitlines():
        if line.startswith("Multiple include guards may be useful for:"):
            break
        if not _HEADER_TRACE_RE.match(line):
            lines.append(line)
    return "\n".join(lines).strip()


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
        self._include_dir_cache: dict[tuple[str, str], list[Path]] = {}

    def check_tools(self) -> bool:
        return self.gcc_path is not None or self.gpp_path is not None

    def _run(self, cmd: list[str], cwd: str | Path, timeout: int = _COMPILE_TIMEOUT_SEC):
        # Разбираются английские сообщения GCC (диагностика, список include-каталогов).
        return subprocess.run(
            cmd,
            env={**os.environ, "LC_ALL": "C"},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            cwd=str(cwd),
            creationflags=0x08000000 if sys.platform == "win32" else 0,
            timeout=timeout,
        )

    def _system_include_dirs(self, compiler, gcc_mcu: str, work_dir: Path) -> list[Path]:
        """Каталоги `#include <...>` самого тулчейна (кешируются)."""
        key = (str(compiler), gcc_mcu)
        if key not in self._include_dir_cache:
            probe = work_dir / "include_probe.cpp"
            probe.write_text("", encoding="utf-8")
            res = self._run([str(compiler), f"-mmcu={gcc_mcu}", "-E", "-v", str(probe)], work_dir)
            dirs: list[Path] = []
            collecting = False
            for line in str(res.stderr or "").splitlines():
                if line.startswith("#include <...> search starts here:"):
                    collecting = True
                elif line.startswith("End of search list."):
                    break
                elif collecting and line.strip():
                    dirs.append(Path(line.strip()).resolve())
            if not dirs:
                return []
            self._include_dir_cache[key] = dirs
        return self._include_dir_cache[key]

    def _foreign_include(self, compiler, gcc_mcu: str, work_dir: Path, stderr: str) -> str | None:
        """Первый подключённый файл вне временного каталога и тулчейна (по выводу `-H`)."""
        headers = [m.group(1) for line in str(stderr or "").splitlines()
                   if (m := _HEADER_TRACE_RE.match(line))]
        if not headers:
            return None
        allowed = [work_dir.resolve(), *self._system_include_dirs(compiler, gcc_mcu, work_dir)]
        for header in headers:
            path = Path(header)
            resolved = (path if path.is_absolute() else work_dir / path).resolve()
            if not any(resolved.is_relative_to(root) for root in allowed):
                return header
        return None

    def compile_cpp(
        self,
        cpp_code: str,
        output_hex: Path,
        mcu_type: str = "atmega328p",
        f_cpu: int | None = None,
        *, diagnostic_elf: Path | None = None,
    ) -> dict:
        """Собирает C++ в HEX; optional exact linked ELF for diagnostics only."""
        result = self._compile_cpp(cpp_code, output_hex, mcu_type, f_cpu, diagnostic_elf)
        if result.get("success") or result.get("stage") in ("security_check", "compilation", "objcopy", "size"):
            self._record_build(Path(output_hex), cpp_code, mcu_type, f_cpu, result)
        return result

    def _record_build(
        self, output_hex: Path, source: str, mcu_type: str, f_cpu: int | None, result: dict
    ) -> None:
        output_hex = output_hex.resolve()
        profile = MCU_PROFILES.get(mcu_type, {})
        info = {
            "status": "ok" if result.get("success") else "failed",
            "source_sha256": _sha256_text(source),
            "mcu": profile.get("gcc_mcu", mcu_type),
            "f_cpu": int(profile.get("f_cpu", 16_000_000) if f_cpu is None else f_cpu),
            "compiler": Path(str(self.gpp_path or self.gcc_path or "")).name,
            "command": result.get("command"),
            "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        if result.get("success") and output_hex.is_file():
            info["hex_sha256"] = hashlib.sha256(output_hex.read_bytes()).hexdigest()
        try:
            build_info_path(output_hex).write_text(
                json.dumps(info, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
        except OSError:
            # Без метаданных проверка актуальности считает HEX неподтверждённым.
            pass

    def _compile_cpp(
        self,
        cpp_code: str,
        output_hex: Path,
        mcu_type: str,
        f_cpu: int | None,
        diagnostic_elf: Path | None = None,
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

        def failure(stage: str, error: str, **extra) -> dict:
            return {
                "success": False, "stage": stage, "error": error,
                "normalized_source": cpp_code, "normalization_notes": normalization_notes, **extra,
            }

        if diagnostic_elf is not None:
            diagnostic_elf = Path(diagnostic_elf).resolve()
            if diagnostic_elf == output_hex:
                return failure("security_check", "Диагностический ELF не может заменить HEX.")
            diagnostic_elf.unlink(missing_ok=True)

        base_flags = [
            f"-mmcu={gcc_mcu_name}",
            f"-DF_CPU={effective_f_cpu}UL",
            "-Os",
            "-Wall",
            "-std=c++14",
        ]
        command = [Path(str(compiler)).name, *base_flags]
        stage = "compilation"
        with tempfile.TemporaryDirectory() as tmp_dir:
            work_dir = Path(tmp_dir)
            src_file = work_dir / "reconstructed.cpp"
            pre_file = work_dir / "reconstructed.ii"
            asm_file = work_dir / "reconstructed.s"
            elf_file = work_dir / "output.elf"
            src_file.write_text(cpp_code, encoding="utf-8")

            try:
                # 1. Препроцессор с трассировкой include: посторонние файлы запрещены.
                pre = self._run([str(compiler), *base_flags, "-H", "-E", "-o", str(pre_file), str(src_file)], work_dir)
                foreign = self._foreign_include(compiler, gcc_mcu_name, work_dir, pre.stderr)
                if foreign:
                    return failure("security_check", f"Подключение файла вне тулчейна запрещено: {foreign}")
                if pre.returncode != 0:
                    return failure(stage, _strip_include_trace(pre.stderr), command=command)

                # 2. Компиляция в ассемблер и проверка директив до сборки.
                comp = self._run([str(compiler), *base_flags, "-S", "-o", str(asm_file), str(pre_file)], work_dir)
                if comp.returncode != 0:
                    return failure(stage, str(comp.stderr or "").strip(), command=command)
                asm_text = asm_file.read_text(encoding="utf-8", errors="replace") if asm_file.is_file() else ""
                directive = find_forbidden_asm_directive(asm_text)
                if directive:
                    return failure("security_check", f"Директива ассемблера {directive} запрещена.")

                # 3. Сборка и компоновка ровно того ассемблера, который проверен.
                link = self._run([str(compiler), *base_flags[:2], "-o", str(elf_file), str(asm_file)], work_dir)
                if link.returncode != 0:
                    return failure(stage, str(link.stderr or "").strip(), command=command)

                # Record *static* SRAM from the linked ELF before the temporary
                # directory disappears. It does not measure stack/heap at run
                # time; a successful link must not be advertised as RAM-safe.
                ram_size = int(profile.get("sram_size", 0))
                ram_static_used = None
                ram_static_end = None
                objdump = (self.toolchain.avr_objdump if self.toolchain and not self.custom_bin_dir
                           else find_tool("avr-objdump", self.custom_bin_dir))
                if objdump and ram_size:
                    sections = self._run([str(objdump), "-h", str(elf_file)], work_dir)
                    if sections.returncode == 0:
                        ram_static_used = parse_avr_static_sram(sections.stdout)
                        ram_static_end = parse_avr_static_sram_end(sections.stdout)

                stage = "objcopy"
                objcopy = self.objcopy_path or find_tool("avr-objcopy", self.custom_bin_dir)
                if not objcopy:
                    return {"success": False, "error": "avr-objcopy не найден."}
                res_copy = self._run(
                    [str(objcopy), "-O", "ihex", "-R", ".eeprom", str(elf_file), str(output_hex)],
                    work_dir,
                    timeout=_OBJCOPY_TIMEOUT_SEC,
                )
                if res_copy.returncode != 0:
                    return failure(stage, str(res_copy.stderr or "").strip())

                # 4. avr-gcc не всегда отказывает при переполнении Flash, поэтому проверяем сами.
                stage = "size"
                flash_size = int(profile.get("flash_size", 0))
                flash_used = None
                if str(profile.get("architecture", "")).lower() == "avr" and flash_size and output_hex.is_file():
                    _image, segments = load_intel_hex(output_hex)
                    flash_used = segments[-1][1] if segments else 0
                    if flash_used > flash_size:
                        return failure(
                            stage,
                            f"Программа не помещается во Flash {mcu_type}: {flash_used} байт "
                            f"из {flash_size}. Такой HEX нельзя прошить или проверить.",
                        )
                if diagnostic_elf is not None:
                    # Copy the *same* ELF that produced the verified HEX;
                    # never correlate a separately rebuilt, potentially different binary.
                    diagnostic_elf.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(elf_file, diagnostic_elf)
            except subprocess.TimeoutExpired as exc:
                return failure(stage, f"Компиляция превысила таймаут ({int(exc.timeout)} с).")
            except OSError as exc:
                return failure(stage, f"Не удалось запустить инструмент AVR: {exc}")
            except (RuntimeError, ValueError) as exc:
                return failure(stage, f"Не удалось проверить размер HEX: {exc}")

        return {
            "success": True,
            "flash_used": flash_used,
            "flash_size": flash_size,
            "ram_static_used": ram_static_used,
            "ram_static_end_exclusive": ram_static_end,
            "ram_size": ram_size,
            "ram_free_before_stack_heap": ram_size - ram_static_used if ram_static_used is not None else None,
            "bootloader_size": int(profile.get("bootloader_size", 0)),
            "hex_path": output_hex,
            "normalized_source": cpp_code,
            "normalization_notes": normalization_notes,
            "command": command,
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

        base_flags = [
            f"-mmcu={gcc_mcu_name}",
            f"-DF_CPU={effective_f_cpu}UL",
            "-Os",
            "-Wall",
            "-Wextra",
            "-std=c++14",
        ]
        with tempfile.TemporaryDirectory() as tmp_dir:
            work_dir = Path(tmp_dir)
            src_file = work_dir / "reconstructed.cpp"
            pre_file = work_dir / "reconstructed.ii"
            src_file.write_text(cpp_code, encoding="utf-8")
            try:
                res = self._run([str(compiler), *base_flags, "-H", "-E", "-o", str(pre_file), str(src_file)], work_dir)
                foreign = self._foreign_include(compiler, gcc_mcu_name, work_dir, res.stderr)
                if foreign:
                    return {
                        "success": False, "stage": "security_check", "diagnostics": [],
                        "error": f"Подключение файла вне тулчейна запрещено: {foreign}",
                    }
                raw_err = _strip_include_trace(res.stderr)
                if res.returncode == 0:
                    res = self._run([str(compiler), "-fsyntax-only", *base_flags, str(pre_file)], work_dir)
                    raw_err = "\n".join(part for part in (raw_err, str(res.stderr or "").strip()) if part)
            except subprocess.TimeoutExpired:
                return {"success": False, "stage": "syntax", "error": "Таймаут проверки синтаксиса.", "diagnostics": []}
            except OSError as exc:
                return {"success": False, "stage": "syntax", "error": str(exc), "diagnostics": []}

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
            "error": "" if res.returncode == 0 else raw_err,
            "output": raw_err,
            "diagnostics": diag_lines,
            "warnings": sum(1 for d in diag_lines if d["severity"] == "warning"),
            "errors": sum(1 for d in diag_lines if "error" in d["severity"]),
            "normalized_source": cpp_code,
            "normalization_notes": normalization_notes,
        }
