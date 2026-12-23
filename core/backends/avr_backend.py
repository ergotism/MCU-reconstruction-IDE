"""
Бэкенд дизассемблирования и ассемблирования прошивок AVR (ATmega328P / Arduino и др.).
Реализует контракт BaseBackend:
1. Безопасная загрузка Intel HEX / BIN через core.hex_utils (защита от OOM).
2. Двухпроходный парсинг avr-objdump (-D -z) в пересобираемый GNU Assembly (.S)
   с сохранением данных (.word/unknown -> .byte) и восстановлением меток.
3. Сборка обратно в .hex или .bin через avr-as + avr-gcc/avr-ld + avr-objcopy
   с таймаутами и блокировкой .incbin/.include.
4. Полный цикл round_trip_verify через BinaryVerifier.compare_files.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent

from core.backends.base_backend import BaseBackend
from core.binary_verifier import BinaryVerifier
from core.hex_utils import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_SPAN_BYTES,
    check_file_size,
    is_hex_path,
    load_intel_hex,
)
from core.mcu_profiles import MCU_PROFILES
from core.toolchain_finder import ToolchainFinder, ToolchainPaths

_INST_PATTERN = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*)\s+(\S+)(?:\s+(.*))?$"
)
_ELIDED_ZEROS_PATTERN = re.compile(r"^\s*\.\.\.\s*$")
# Команда, обрезанная концом образа: вместо неё objdump пишет «Address ... is out of bounds».
_TRUNCATED_PATTERN = re.compile(
    r"^([ \t]*([0-9a-fA-F]+):\t)((?:[0-9a-fA-F]{2} )+)[ \t]*Address 0x[0-9a-fA-F]+ is out of bounds\..*$",
    re.MULTILINE,
)
_MIN_ERASED_RUN = 32  # байт 0xFF подряд: в листинге одной строкой .fill
_HEX_ADDR_PATTERN = re.compile(r"0x([0-9a-fA-F]+)")
_REL_OFFSET_PATTERN = re.compile(r"\.\s*([+-]\s*\d+)")
_DANGEROUS_ASM_DIRECTIVE_PATTERN = re.compile(r"(?im)^\s*\.(?:incbin|include)\b")
_SECTION_META_PATTERN = re.compile(r"^\s*;\s*@section\s+(\.[A-Za-z0-9_]+)\s+(0x[0-9a-fA-F]+|\d+)\s*$")
_SAFE_SECTION_NAME_PATTERN = re.compile(r"^\.[A-Za-z0-9_]+$")

_UNCONDITIONAL_CF = frozenset({"jmp", "call", "rjmp", "rcall"})
_SUBPROCESS_TIMEOUT_SEC = 60


def _win_creation_flags() -> int:
    return 0x08000000 if sys.platform == "win32" else 0


def _objdump_machine(avr_arch: str) -> str:
    """Имя архитектуры для ``avr-objdump -m``.

    BFD разбирает avr5/avr51/avr6 как номер машины, а имя avrxmegaN не знает:
    у него номер 100 + N (ATmega4809 — avrxmega3, это ``avr:103``).
    """
    match = re.fullmatch(r"avrxmega(\d)", avr_arch.lower())
    return f"avr:{100 + int(match.group(1))}" if match else avr_arch


def _truncated_as_data(objdump_text: str, end: int) -> str:
    """Команду, не уместившуюся до конца образа, выдаёт как данные — только её настоящие байты."""
    def as_data(match: "re.Match[str]") -> str:
        real = match.group(3).split()[:max(0, end - int(match.group(2), 16))]
        return f"{match.group(1)}{' '.join(real)} \t.word" if real else ""

    return _TRUNCATED_PATTERN.sub(as_data, objdump_text)


def _unsupported_mnemonics(avr_arch: str) -> frozenset[str]:
    """Мнемоники, которые avr-objdump может «увидеть» в данных, а avr-as не соберёт.

    objdump -D дизассемблирует и таблицы (PROGMEM, шрифты), поэтому случайные
    слова превращаются в инструкции других семейств AVR. Такие слова выводятся
    как .byte, иначе обратная сборка падает.
    """
    arch = avr_arch.lower()
    bad = {"xch", "las", "lac", "lat"}
    if arch.startswith("avrxmega"):
        return frozenset(bad)
    bad.add("des")
    if arch != "avr6":
        bad |= {"eijmp", "eicall"}
    if arch in {"avr2", "avr25", "avr4"}:
        bad |= {"jmp", "call"}
    if arch in {"avr2", "avr25", "avr3", "avr35", "avr4"}:  # в avr31 elpm есть (ATmega103)
        bad.add("elpm")
    if arch in {"avr2", "avr25", "avr3", "avr31", "avr35"}:
        bad |= {"mul", "muls", "mulsu", "fmul", "fmuls", "fmulsu"}
    return frozenset(bad)


def _is_branch_or_jump(mnem: str) -> bool:
    if mnem in _UNCONDITIONAL_CF:
        return True
    # В AVR инструкция `break` не является ветвлением
    return mnem.startswith("br") and mnem != "break"


def _extract_target_addr(
    addr: int,
    byte_len: int,
    mnem: str,
    ops: str,
    comment: str,
) -> Optional[int]:
    """Извлекает абсолютный целевой адрес перехода из операндов или комментария objdump."""
    # Для относительных переходов (rjmp/rcall/br*) objdump печатает абсолютный адрес после ';'
    if mnem in ("rjmp", "rcall") or (mnem.startswith("br") and mnem != "break"):
        m_comment = _HEX_ADDR_PATTERN.search(comment)
        if m_comment:
            return int(m_comment.group(1), 16)
        m_rel = _REL_OFFSET_PATTERN.search(ops)
        if m_rel:
            delta = int(m_rel.group(1).replace(" ", ""))
            return addr + byte_len + delta
        return None

    # Для абсолютных jmp/call сначала смотрим операнд, затем комментарий
    m_ops = _HEX_ADDR_PATTERN.search(ops)
    if m_ops:
        return int(m_ops.group(1), 16)
    m_comment = _HEX_ADDR_PATTERN.search(comment)
    if m_comment:
        return int(m_comment.group(1), 16)
    return None


def _check_asm_safety(asm_text: str) -> Optional[str]:
    """Запрещает директивы .include / .incbin для защиты от чтения локальных файлов."""
    for lineno, line in enumerate(asm_text.splitlines(), start=1):
        code_part = line.split(";", 1)[0]
        if _DANGEROUS_ASM_DIRECTIVE_PATTERN.match(code_part):
            return (
                f"Строка {lineno}: директивы .include / .incbin запрещены при сборке "
                "из соображений безопасности."
            )
    return None


def _extract_segments_from_asm(asm_text: str) -> List[Dict[str, Any]]:
    """Извлекает карту сегментов из служебных комментариев '; @section .name 0xADDR'."""
    result: List[Dict[str, Any]] = []
    for line in asm_text.splitlines():
        m = _SECTION_META_PATTERN.match(line)
        if m:
            sec_name = m.group(1)
            sec_addr = int(m.group(2), 0)
            if _SAFE_SECTION_NAME_PATTERN.match(sec_name) and sec_addr >= 0:
                result.append({"name": sec_name, "start": sec_addr})
    return result


def _erased_runs(
    instructions: List[Tuple[int, List[str], str, str, str, bool]],
    sections: Dict[int, str],
    breaks: set[int],
) -> Dict[int, Tuple[int, int]]:
    """Длинные участки стёртой flash: {первый индекс: (индекс после, байт)}.

    Участок не проходит через метки и векторы (``breaks``), но может начинаться с них.
    """
    runs: Dict[int, Tuple[int, int]] = {}
    index = 0
    while index < len(instructions):
        addr, tokens, *_, is_raw = instructions[index]
        end, size = index, 0
        while end < len(instructions):
            current, current_tokens, *_, current_raw = instructions[end]
            if not (current_raw and current == addr + size and all(b == "ff" for b in current_tokens)
                    and sections.get(current) == sections.get(addr) and (end == index or current not in breaks)):
                break
            size += len(current_tokens)
            end += 1
        if size >= _MIN_ERASED_RUN:
            runs[index] = (end, size)
        index = max(end, index + 1)
    return runs


def _drop_alignment_byte(output: Path, start: int, size: int) -> None:
    """Убирает 0x00, которым линкер выравнивает .text нечётной длины (только в конце образа)."""
    if size % 2 == 0:
        return
    if is_hex_path(output):
        image, _ = load_intel_hex(output)
        if image.maxaddr() == start + size and image[start + size] == 0:
            del image[start + size]
            image.write_hex_file(str(output))
        return
    data = output.read_bytes()
    if len(data) == size + 1 and data[-1] == 0:
        output.write_bytes(data[:-1])


class AVRBackend(BaseBackend):
    backend_id = "avr"
    display_name = "AVR GNU Binutils"
    supported_architectures = ("avr",)
    supports_assembly = True
    """Бэкенд дизассемблирования и сборки прошивок для микроконтроллеров AVR."""

    def __init__(
        self,
        toolchain: Optional[ToolchainPaths] = None,
        profile: Optional[dict] = None,
        custom_bin_dir: Optional[str] = None,
    ):
        if toolchain is not None and not custom_bin_dir:
            self.tools = toolchain
        elif custom_bin_dir:
            self.tools = ToolchainFinder.find_all_tools(custom_bin_dir)
        else:
            self.tools = ToolchainFinder.find_all_tools()
        self.profile = profile or MCU_PROFILES.get(
            "atmega328p",
            {"gcc_mcu": "atmega328p", "avr_arch": "avr5", "ld_emulation": "avr5"},
        )

    def _get_profile(self, mcu_type: Optional[str] = None) -> dict:
        if mcu_type and mcu_type in MCU_PROFILES:
            return MCU_PROFILES[mcu_type]
        return self.profile

    @staticmethod
    def _get_avr_arch(profile: dict) -> str:
        return str(profile.get("avr_arch") or profile.get("arch") or "avr5")

    def check_tools(self, mcu_type: Optional[str] = None) -> tuple[bool, list[str]]:
        missing: list[str] = []
        if not self.tools.avr_as:
            missing.append("avr-as")
        if not self.tools.avr_objdump:
            missing.append("avr-objdump")
        if not self.tools.avr_objcopy:
            missing.append("avr-objcopy")
        if not self.tools.avr_gcc and not self.tools.avr_ld:
            missing.append("avr-gcc (или avr-ld)")
        return (len(missing) == 0), missing

    def _prepare_segment_binaries(
        self,
        firmware_path: Path,
        temp_dir: Path,
        max_span_bytes: int = DEFAULT_MAX_SPAN_BYTES,
    ) -> Tuple[List[Tuple[str, int, int, Path]], int, List[Dict[str, Any]]]:
        """
        Подготавливает один или несколько бинарных файлов сегментов для avr-objdump.
        Для многосегментного Intel HEX (например, приложение + бутлоадер) каждый сегмент
        выносится в отдельную секцию .seg_N, чтобы не заполнять разрывы лишними 0xFF.
        """
        if is_hex_path(firmware_path):
            ih, seg_tuples = load_intel_hex(
                firmware_path,
                max_file_bytes=DEFAULT_MAX_FILE_BYTES,
                max_span_bytes=max_span_bytes,
            )
            if not seg_tuples:
                return [], 0, []

            prepared: List[Tuple[str, int, int, Path]] = []
            segments: List[Dict[str, Any]] = []
            single = len(seg_tuples) == 1
            for idx, (start, end) in enumerate(seg_tuples):
                sec_name = ".text" if single else f".seg_{idx}"
                seg_bytes = bytes(ih.tobinstr(start=start, end=end - 1))
                seg_file = temp_dir / (
                    f"{firmware_path.stem}_converted.bin" if single else f"seg_{idx}.bin"
                )
                seg_file.write_bytes(seg_bytes)
                prepared.append((sec_name, start, end, seg_file))
                segments.append({"name": sec_name, "start": start, "end": end})
            return prepared, seg_tuples[0][0], segments

        size = check_file_size(firmware_path, max_file_bytes=max_span_bytes)
        if size == 0:
            return [], 0, []
        return [(".text", 0, size, firmware_path)], 0, [{"name": ".text", "start": 0, "end": size}]

    def _run_objdump(self, avr_arch: str, base_addr: int, bin_file: Path) -> str:
        cmd = [
            str(self.tools.avr_objdump),
            "-m", _objdump_machine(avr_arch),
            "-D",
            "-z",  # не сворачивать нулевые блоки в '...'
            "-b", "binary",
            f"--adjust-vma=0x{base_addr:x}",
            str(bin_file),
        ]
        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                creationflags=_win_creation_flags(),
                timeout=_SUBPROCESS_TIMEOUT_SEC,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"avr-objdump превысил таймаут ({_SUBPROCESS_TIMEOUT_SEC} с)."
            ) from exc

        if proc.returncode != 0:
            raise RuntimeError(f"avr-objdump вернул ошибку: {proc.stderr.strip()}")
        return _truncated_as_data(proc.stdout, base_addr + bin_file.stat().st_size)

    def _section_size(self, obj_file: Path, name: str) -> Optional[int]:
        if not self.tools.avr_objdump:
            return None
        try:
            proc = subprocess.run(
                [str(self.tools.avr_objdump), "-h", str(obj_file)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace",
                creationflags=_win_creation_flags(), timeout=_SUBPROCESS_TIMEOUT_SEC,
            )
        except (subprocess.TimeoutExpired, OSError):
            return None
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) > 2 and parts[1] == name:
                return int(parts[2], 16)
        return None

    def disassemble(
        self,
        input_firmware: Union[str, Path],
        output_asm: Optional[Union[str, Path]] = None,
        mcu_type: str = "atmega328p",
        max_span_bytes: int = DEFAULT_MAX_SPAN_BYTES,
    ) -> dict[str, Any]:
        """Дизассемблирует прошивку (.hex/.bin) в собираемый GNU ASM + метаданные."""
        p = Path(input_firmware)
        if not p.is_file():
            raise FileNotFoundError(f"Файл прошивки не найден: {p}")

        if not self.tools.avr_objdump:
            raise RuntimeError(
                "Утилита avr-objdump не найдена. Установите AVR toolchain (или Arduino IDE) "
                "и укажите путь в настройках."
            )

        profile = self._get_profile(mcu_type)
        avr_arch = self._get_avr_arch(profile)

        with tempfile.TemporaryDirectory(prefix="mcu_disasm_") as tmp:
            tmp_path = Path(tmp)
            prepared, base_addr, segments = self._prepare_segment_binaries(
                p, tmp_path, max_span_bytes=max_span_bytes
            )
            if not prepared:
                raise ValueError(f"Файл прошивки пуст: {p}")

            section_dumps: List[Tuple[str, int, str]] = []
            for sec_name, start, _end, bin_file in prepared:
                stdout = self._run_objdump(avr_arch, start, bin_file)
                section_dumps.append((sec_name, start, stdout))

            if len(section_dumps) == 1 and section_dumps[0][0] == ".text" and section_dumps[0][1] == 0:
                parsed = self.parse_objdump_to_asm(
                    objdump_text=section_dumps[0][2],
                    mcu_type=mcu_type,
                    source_name=p.name,
                )
            else:
                parsed = self._parse_section_dumps(
                    section_dumps=section_dumps,
                    mcu_type=mcu_type,
                    source_name=p.name,
                )

        parsed["base_addr"] = base_addr
        parsed["segments"] = segments

        if output_asm is not None:
            out_p = Path(output_asm)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(parsed["asm_text"], encoding="utf-8")
            parsed["asm_path"] = out_p

        return parsed

    # Алиас для обратной совместимости (возвращает кортеж)
    def disassemble_to_gnu_asm(
        self,
        firmware_path: Union[str, Path],
        mcu_type: str = "atmega328p",
    ) -> Tuple[str, Dict[int, str], List[Tuple[str, str]]]:
        parsed = self.disassemble(firmware_path, mcu_type=mcu_type)
        return parsed["asm_text"], parsed["vector_table"], parsed["call_graph"]

    def parse_objdump_to_asm(
        self,
        objdump_text: str,
        mcu_type: str = "atmega328p",
        source_name: str = "",
    ) -> dict[str, Any]:
        """Двухпроходный парсинг вывода avr-objdump в собираемый GNU ASM + метаданные."""
        return self._parse_section_dumps(
            section_dumps=[(".text", 0, objdump_text)],
            mcu_type=mcu_type,
            source_name=source_name,
        )

    def _parse_section_dumps(
        self,
        section_dumps: List[Tuple[str, int, str]],
        mcu_type: str = "atmega328p",
        source_name: str = "",
    ) -> dict[str, Any]:
        """Парсит один или несколько сегментов objdump с общим пространством меток."""
        profile = self._get_profile(mcu_type)
        vectors_cfg: Dict[int, str] = dict(profile.get("vectors", {}))
        gcc_mcu = str(profile.get("gcc_mcu", mcu_type))
        avr_arch = self._get_avr_arch(profile)
        unsupported = _unsupported_mnemonics(avr_arch)

        # (addr, raw_bytes_list, mnem, ops, comment, is_raw_data)
        instructions: List[Tuple[int, List[str], str, str, str, bool]] = []
        insn_section: Dict[int, str] = {}
        known_addrs: set[int] = set()
        raw_data_words = 0

        for sec_name, _sec_start, objdump_text in section_dumps:
            for line in objdump_text.splitlines():
                if _ELIDED_ZEROS_PATTERN.match(line):
                    raise ValueError(
                        "Обнаружена строка '...' (свёрнутые нулевые байты) в выводе objdump. "
                        "Передайте флаг -z в avr-objdump, чтобы сохранить побитовую точность."
                    )
                m = _INST_PATTERN.match(line)
                if not m:
                    continue

                addr = int(m.group(1), 16)
                byte_tokens = [b.lower() for b in m.group(2).split()]
                mnem = m.group(3).lower()
                ops_raw = (m.group(4) or "").strip()

                ops = ops_raw
                comment = ""
                if ";" in ops_raw:
                    ops, comment = (part.strip() for part in ops_raw.split(";", 1))

                is_raw_data = mnem.startswith(".") or mnem == "unknown" or mnem in unsupported
                if is_raw_data:
                    raw_data_words += 1

                instructions.append((addr, byte_tokens, mnem, ops, comment, is_raw_data))
                insn_section[addr] = sec_name
                known_addrs.add(addr)

        # Определяем реальную границу таблицы векторов по цели вектора RESET (на 0x0000),
        # чтобы в коротких bare-metal прошивках (где код начинается раньше 0x0068)
        # инструкции внутри reset_handler не размечались как векторы прерываний.
        insn_by_addr = {item[0]: item for item in instructions}
        vector_table_end = 0
        if 0x0000 in vectors_cfg and 0x0000 in insn_by_addr:
            r_addr, r_bytes, r_mnem, r_ops, r_comment, r_raw = insn_by_addr[0x0000]
            if not r_raw and r_mnem in ("jmp", "rjmp"):
                r_target = _extract_target_addr(r_addr, len(r_bytes), r_mnem, r_ops, r_comment)
                if r_target is not None and r_target > 0x0000:
                    vector_table_end = r_target
                else:
                    vector_table_end = r_addr + len(r_bytes)

        active_vectors: Dict[int, str] = {
            a: nm for a, nm in vectors_cfg.items() if a < vector_table_end and a in known_addrs
        }

        # Первый проход: сбор целевых адресов векторов, вызовов и переходов
        vector_targets: List[Tuple[int, str, int]] = []  # (vec_addr, vec_name, target)
        call_targets: Dict[int, List[int]] = {}          # target -> [caller_insn_addr, ...]
        jump_targets: set[int] = set()
        resolved_targets: Dict[int, int] = {}            # insn_addr -> target_addr

        for addr, byte_tokens, mnem, ops, comment, is_raw_data in instructions:
            if is_raw_data or not _is_branch_or_jump(mnem):
                continue

            target = _extract_target_addr(addr, len(byte_tokens), mnem, ops, comment)
            if target is None or target not in known_addrs:
                continue

            resolved_targets[addr] = target

            if addr in active_vectors and mnem in ("jmp", "rjmp"):
                vector_targets.append((addr, active_vectors[addr], target))
            elif mnem in ("call", "rcall"):
                call_targets.setdefault(target, []).append(addr)
            else:
                jump_targets.add(target)

        # Назначение меток по приоритету (гарантируем уникальность имени для адреса)
        labels: Dict[int, str] = {}
        used_names: set[str] = set()

        def assign_label(addr: int, name: str) -> None:
            if addr in labels or addr not in known_addrs:
                return
            candidate = name
            if candidate in used_names:
                candidate = f"{name}_{addr:04x}"
            labels[addr] = candidate
            used_names.add(candidate)

        # 1. Вектор RESET -> reset_handler
        for vec_addr, vec_name, target in vector_targets:
            if vec_name == "RESET":
                assign_label(target, "reset_handler")

        # Свободные векторы ведут на общий переход (jmp 0 или jmp __vector_default).
        shared = Counter(target for _vec, vec_name, target in vector_targets if vec_name != "RESET")
        for target, count in shared.most_common():
            if count > 1 and insn_by_addr[target][2] in ("jmp", "rjmp"):
                assign_label(target, "__bad_interrupt")

        # 2. Остальные векторы прерываний -> ISR_<NAME>
        for vec_addr, vec_name, target in vector_targets:
            if vec_name != "RESET":
                assign_label(target, f"ISR_{vec_name}")

        # 3. Цели call/rcall -> sub_xxxx
        for target in sorted(call_targets):
            assign_label(target, f"sub_{target:04x}")

        # 4. Начало таблицы векторов (0x0000), если туда есть переход и метка ещё не задана
        if 0x0000 in known_addrs and 0x0000 not in labels:
            assign_label(0x0000, "__vectors_start")

        # 5. Остальные переходы -> loc_xxxx
        for target in sorted(jump_targets):
            assign_label(target, f"loc_{target:04x}")

        # Вычисляем метаданные функций (sub_*) и граф вызовов
        # Определяем принадлежность инструкции к функции по ближайшему предыдущему entry-label
        entry_addrs = sorted(
            a for a, nm in labels.items()
            if nm in ("reset_handler", "__bad_interrupt") or nm.startswith(("ISR_", "sub_"))
        )

        def enclosing_func_name(insn_addr: int) -> str:
            owner = None
            for ea in entry_addrs:
                if ea <= insn_addr:
                    owner = labels[ea]
                else:
                    break
            return owner or f"addr_{insn_addr:04x}"

        call_graph: List[Tuple[str, str]] = []
        callees_by_func: Dict[str, List[str]] = {}
        for target, callers in sorted(call_targets.items()):
            callee_name = labels.get(target, f"sub_{target:04x}")
            for caller_addr in callers:
                caller_name = enclosing_func_name(caller_addr)
                call_graph.append((caller_name, callee_name))
                lst = callees_by_func.setdefault(caller_name, [])
                if callee_name not in lst:
                    lst.append(callee_name)

        functions: List[Dict[str, Any]] = []
        for target in sorted(call_targets):
            fn_name = labels[target]
            if not fn_name.startswith("sub_"):
                continue
            functions.append({
                "name": fn_name,
                "address": target,
                "address_hex": f"0x{target:04X}",
                "callers": [f"0x{c:04X}" for c in call_targets[target]],
                "callees": callees_by_func.get(fn_name, []),
            })

        vtable: Dict[int, str] = dict(sorted(active_vectors.items()))

        # Второй проход: генерация чистого GNU ASM
        is_multi = len(section_dumps) > 1 or (section_dumps and (section_dumps[0][0] != ".text" or section_dumps[0][1] != 0))
        first_sec_name = section_dumps[0][0] if section_dumps else ".text"
        asm_out: List[str] = [
            "; ==========================================================================",
            "; RECONSTRUCTED GNU ASSEMBLY DUMP (MCU RECONSTRUCTION IDE)",
            f"; Source: {source_name or 'memory'}",
            f"; Target: {gcc_mcu.upper()} ({avr_arch})",
            "; ==========================================================================",
        ]
        if is_multi:
            for sec_name, sec_start, _dump in section_dumps:
                asm_out.append(f"; @section {sec_name} 0x{sec_start:04X}")

        asm_out.extend([
            f'.section {first_sec_name},"ax",@progbits',
            ".global __vectors",
        ])
        if "reset_handler" in used_names:
            asm_out.append(".global reset_handler")
        asm_out.append("")
        asm_out.append("__vectors:")

        current_sec = first_sec_name
        erased = _erased_runs(instructions, insn_section, set(labels) | set(active_vectors))
        skip_until = 0
        for index, (addr, byte_tokens, mnem, ops, comment, is_raw_data) in enumerate(instructions):
            if index < skip_until:
                continue
            sec = insn_section.get(addr, first_sec_name)
            if sec != current_sec:
                asm_out.append("")
                asm_out.append(f'.section {sec},"ax",@progbits')
                current_sec = sec

            if addr in labels:
                asm_out.append(f"\n{labels[addr]}:")

            if index in erased:
                skip_until, size = erased[index]
                asm_out.append(
                    f"    .fill {size}, 1, 0xff  ; 0x{addr:04X}: erased flash 0x{addr:04X}..0x{addr + size - 1:04X}"
                )
                continue

            vec_note = f"  ; Vector 0x{addr:04X}: {active_vectors[addr]}" if addr in active_vectors else ""

            if is_raw_data:
                byte_csv = ", ".join(f"0x{b}" for b in byte_tokens)
                asm_out.append(f"    .byte {byte_csv}  ; 0x{addr:04X}: raw data ({mnem}){vec_note}")
                continue

            formatted_ops = ops
            if addr in resolved_targets:
                t_label = labels[resolved_targets[addr]]
                if "," in ops and mnem.startswith("br"):
                    bit_part = ops.split(",", 1)[0].strip()
                    formatted_ops = f"{bit_part}, {t_label}"
                else:
                    formatted_ops = t_label

            raw_hex = " ".join(byte_tokens)
            if formatted_ops:
                asm_out.append(f"    {mnem} {formatted_ops}  ; 0x{addr:04X}: {raw_hex}{vec_note}")
            else:
                asm_out.append(f"    {mnem}  ; 0x{addr:04X}: {raw_hex}{vec_note}")

        asm_text = "\n".join(asm_out) + "\n"
        return {
            "asm_text": asm_text,
            "vector_table": vtable,
            "labels": {f"0x{a:04X}": nm for a, nm in sorted(labels.items())},
            "functions": functions,
            "entry_points": [
                {"name": labels[a], "address": a, "address_hex": f"0x{a:04X}"}
                for a in entry_addrs
            ],
            "call_graph": call_graph,
            "stats": {
                "instructions": len(instructions) - raw_data_words,
                "raw_data_words": raw_data_words,
                "total_entries": len(instructions),
                "vectors_found": len(vtable),
                "functions_found": len(functions),
            },
        }

    def assemble(
        self,
        asm_path: Union[str, Path],
        output_path: Union[str, Path],
        mcu_type: str = "atmega328p",
        segments: Optional[List[dict]] = None,
        allow_includes: bool = False,
    ) -> dict[str, Any]:
        """Собирает GNU ASM файл в .hex или .bin через avr-as, avr-gcc/avr-ld, avr-objcopy."""
        asm_p = Path(asm_path)
        out_p = Path(output_path)

        if not asm_p.is_file():
            return {"success": False, "output_path": None, "error": f"ASM файл не найден: {asm_p}"}

        if not self.tools.avr_as or not self.tools.avr_objcopy:
            return {
                "success": False,
                "output_path": None,
                "error": "Утилиты avr-as или avr-objcopy не найдены в тулчейне.",
            }
        if not self.tools.avr_gcc and not self.tools.avr_ld:
            return {
                "success": False,
                "output_path": None,
                "error": "Ни avr-gcc, ни avr-ld не найдены в тулчейне.",
            }

        try:
            asm_text = asm_p.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return {"success": False, "output_path": None, "error": f"Ошибка чтения ASM: {exc}"}

        if not allow_includes:
            safety_err = _check_asm_safety(asm_text)
            if safety_err:
                return {"success": False, "output_path": None, "error": safety_err}

        profile = self._get_profile(mcu_type)
        avr_arch = self._get_avr_arch(profile)
        gcc_mcu = str(profile.get("gcc_mcu", mcu_type))
        ld_emul = str(profile.get("ld_emulation", avr_arch))

        eff_segments = list(segments) if segments else _extract_segments_from_asm(asm_text)
        normalized_segments: List[Tuple[str, int]] = []
        for idx, seg in enumerate(eff_segments):
            if not isinstance(seg, dict) or "start" not in seg:
                continue
            sec_name = str(seg.get("name") or (".text" if len(eff_segments) == 1 else f".seg_{idx}"))
            if not _SAFE_SECTION_NAME_PATTERN.match(sec_name):
                return {
                    "success": False,
                    "output_path": None,
                    "error": f"Недопустимое имя секции: {sec_name!r}",
                }
            normalized_segments.append((sec_name, int(seg["start"])))

        if not normalized_segments:
            normalized_segments = [(".text", 0)]

        flags = _win_creation_flags()

        with tempfile.TemporaryDirectory(prefix="mcu_asm_build_") as tmp:
            tmp_p = Path(tmp)
            obj_file = tmp_p / "output.o"
            elf_file = tmp_p / "output.elf"

            cmd_as = [
                str(self.tools.avr_as),
                f"-mmcu={avr_arch}",
                "-o", str(obj_file),
                str(asm_p),
            ]
            try:
                p_as = subprocess.run(
                    cmd_as,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    errors="replace",
                    creationflags=flags,
                    timeout=_SUBPROCESS_TIMEOUT_SEC,
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                return {"success": False, "output_path": None, "error": f"Ошибка запуска avr-as: {exc}"}

            if p_as.returncode != 0:
                return {"success": False, "output_path": None, "error": f"Ошибка avr-as:\n{p_as.stderr}"}

            is_single_text = len(normalized_segments) == 1 and normalized_segments[0][0] == ".text"
            if self.tools.avr_gcc:
                cmd_ld = [str(self.tools.avr_gcc), f"-mmcu={gcc_mcu}", "-nostdlib"]
                if is_single_text:
                    cmd_ld.append(f"-Wl,-Ttext=0x{normalized_segments[0][1]:x}")
                else:
                    for sec_name, sec_start in normalized_segments:
                        cmd_ld.append(f"-Wl,--section-start={sec_name}=0x{sec_start:x}")
                cmd_ld.extend(["-o", str(elf_file), str(obj_file)])
            else:
                cmd_ld = [str(self.tools.avr_ld), "-m", ld_emul]
                if is_single_text:
                    cmd_ld.append(f"-Ttext=0x{normalized_segments[0][1]:x}")
                else:
                    for sec_name, sec_start in normalized_segments:
                        cmd_ld.append(f"--section-start={sec_name}=0x{sec_start:x}")
                cmd_ld.extend(["-o", str(elf_file), str(obj_file)])

            try:
                p_ld = subprocess.run(
                    cmd_ld,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    errors="replace",
                    creationflags=flags,
                    timeout=_SUBPROCESS_TIMEOUT_SEC,
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                return {"success": False, "output_path": None, "error": f"Ошибка линковки: {exc}"}

            if p_ld.returncode != 0:
                return {"success": False, "output_path": None, "error": f"Ошибка линковки:\n{p_ld.stderr}"}

            out_format = "ihex" if is_hex_path(out_p) else "binary"
            out_p.parent.mkdir(parents=True, exist_ok=True)
            cmd_copy = [str(self.tools.avr_objcopy), "-O", out_format]
            if is_single_text:
                cmd_copy.extend(["-j", ".text", "-j", ".data"])
            else:
                for sec_name, _sec_start in normalized_segments:
                    cmd_copy.extend(["-j", sec_name])
            cmd_copy.extend([str(elf_file), str(out_p)])
            try:
                p_copy = subprocess.run(
                    cmd_copy,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    errors="replace",
                    creationflags=flags,
                    timeout=_SUBPROCESS_TIMEOUT_SEC,
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                return {"success": False, "output_path": None, "error": f"Ошибка avr-objcopy: {exc}"}

            if p_copy.returncode != 0:
                return {"success": False, "output_path": None, "error": f"Ошибка avr-objcopy:\n{p_copy.stderr}"}
            text_size = self._section_size(obj_file, ".text")

        if text_size is not None:
            _drop_alignment_byte(out_p, dict(normalized_segments).get(".text", 0), text_size)
        return {"success": True, "output_path": out_p, "error": ""}

    # Алиас для обратной совместимости (возвращает кортеж)
    def assemble_and_link(
        self,
        asm_file_path: Union[str, Path],
        output_bin_path: Union[str, Path],
        mcu_type: str = "atmega328p",
    ) -> Tuple[bool, str]:
        res = self.assemble(asm_file_path, output_bin_path, mcu_type=mcu_type)
        return bool(res["success"]), str(res.get("error", ""))

    def round_trip_verify(
        self,
        original_firmware: Union[str, Path],
        asm_output: Union[str, Path],
        reassembled_output: Union[str, Path],
        mcu_type: str = "atmega328p",
    ) -> dict[str, Any]:
        """Полный цикл: дизассемблирование -> обратная сборка -> битовая верификация."""
        orig_p = Path(original_firmware)
        asm_p = Path(asm_output)
        reasm_p = Path(reassembled_output)

        ok, missing = self.check_tools()
        if not ok:
            return {
                "success": False,
                "is_verified": False,
                "error": f"Отсутствуют утилиты AVR toolchain: {', '.join(missing)}",
            }

        try:
            disasm = self.disassemble(orig_p, output_asm=asm_p, mcu_type=mcu_type)
        except Exception as exc:
            return {
                "success": False,
                "is_verified": False,
                "stage": "disassemble",
                "error": str(exc),
            }

        asm_res = self.assemble(
            asm_p,
            reasm_p,
            mcu_type=mcu_type,
            segments=disasm.get("segments"),
        )
        if not asm_res["success"]:
            return {
                "success": False,
                "is_verified": False,
                "stage": "assemble",
                "disassembly": disasm,
                "error": asm_res.get("error", "Ошибка обратной сборки."),
            }

        try:
            verification = BinaryVerifier.compare_files(orig_p, reasm_p)
        except Exception as exc:
            return {
                "success": False,
                "is_verified": False,
                "stage": "verify",
                "disassembly": disasm,
                "error": f"Ошибка побитовой верификации: {exc}",
            }

        return {
            "success": True,
            "is_verified": bool(verification["is_exact_match"]),
            "disassembly": disasm,
            "assembly": asm_res,
            "verification": verification,
        }

    def verify_asm_file(
        self,
        original_firmware: Union[str, Path],
        asm_file: Union[str, Path],
        reassembled_output: Union[str, Path],
        mcu_type: str = "atmega328p",
        segments: Optional[List[dict]] = None,
    ) -> dict[str, Any]:
        """Пересобирает существующий (отредактированный) .asm и сверяет с оригиналом."""
        asm_res = self.assemble(
            asm_file,
            reassembled_output,
            mcu_type=mcu_type,
            segments=segments,
        )
        if not asm_res["success"]:
            return {
                "success": False,
                "is_verified": False,
                "stage": "assemble",
                "error": asm_res.get("error", "Ошибка сборки ASM."),
            }
        try:
            verification = BinaryVerifier.compare_files(original_firmware, reassembled_output)
        except Exception as exc:
            return {
                "success": False,
                "is_verified": False,
                "stage": "verify",
                "error": f"Ошибка побитовой верификации: {exc}",
            }
        return {
            "success": True,
            "is_verified": bool(verification["is_exact_match"]),
            "assembly": asm_res,
            "verification": verification,
        }
