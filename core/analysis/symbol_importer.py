"""
Импорт символов из `.elf`, `.map` (GNU ld) и `.sym` (`nm` / IDA / простой формат)
в слой `"imported"` базы `AnalysisDB` (Stage 6C, без Qt).

Чистый Python (без `pyelftools` и внешних утилит):
- ELF32 / ELF64, little-endian и big-endian, разбор `.symtab` / `.dynsym` / `.strtab`.
- Автоматический маппинг адресных пространств AVR в ELF/MAP:
  - Flash: `0x00000000..0x007FFFFF`
  - SRAM:  `0x00800000..0x0080FFFF` -> `addr & 0xFFFF`
  - EEPROM:`0x00810000..0x0081FFFF` -> `addr & 0xFFFF` (секция `.eeprom`)
- Защита от огромных и повреждённых файлов (лимит 64 МБ, проверки границ смещений).
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from core.analysis.analysis_db import (
    AnalysisDB,
    FunctionRecord,
    SymbolKind,
    is_valid_identifier,
    normalize_address,
)
from core.mcu_profiles import get_mcu_profile

MAX_SYMBOL_FILE_BYTES = 64 * 1024 * 1024  # 64 МБ
MAX_ELF_SECTIONS = 4096
MAX_ELF_SYMBOLS = 200_000

# Константы ELF
_ELF_MAGIC = b"\x7fELF"
_SHT_SYMTAB = 2
_SHT_STRTAB = 3
_SHT_DYNSYM = 11
_SHN_UNDEF = 0
_SHN_ABS = 0xFFF1
_SHN_COMMON = 0xFFF2
_SHN_LORESERVE = 0xFF00
_STT_NOTYPE = 0
_STT_OBJECT = 1
_STT_FUNC = 2
_STT_SECTION = 3
_STT_FILE = 4
_STB_LOCAL = 0
_STB_GLOBAL = 1
_STB_WEAK = 2

_MAP_SYM_RE = re.compile(
    r"^\s+0x([0-9a-fA-F]{4,16})\s+([A-Za-z_.$][A-Za-z0-9_.$@]*)\s*$"
)
_MAP_SEC_RE = re.compile(
    r"^(\.[A-Za-z0-9_.-]+)(?:\s+0x[0-9a-fA-F]+|\s*$)"
)
_NM_4_RE = re.compile(
    r"^\s*(?:0x)?([0-9a-fA-F]{4,16})\s+(?:0x)?([0-9a-fA-F]{1,16})\s+([A-Za-z?])\s+([^\s;]+)"
)
_NM_3_RE = re.compile(
    r"^\s*(?:0x)?([0-9a-fA-F]{4,16})\s+([A-Za-z?])\s+([^\s;]+)"
)
_SYM_EQ_RE = re.compile(
    r"^\s*(?:0x)?([0-9a-fA-F]{2,16})\s*[:= ]\s*([A-Za-z_.$][A-Za-z0-9_.$@]*)\s*(?:;.*)?$"
)
_IGNORED_PREFIXES = (".L", "$a", "$t", "$d", "$x", "__trampolines")
_DEBUG_SECTIONS = (".debug", ".comment", ".note", ".stab", ".shstrtab", ".strtab", ".symtab", ".fuse", ".lock", ".signature")


@dataclass(frozen=True)
class ImportedSymbol:
    """Один символ, извлечённый из `.elf`, `.map` или `.sym`."""

    name: str
    address: int
    kind: SymbolKind  # "function" | "global" | "label"
    size: int = 0
    section: str = ""
    binding: str = ""  # "global" | "local" | "weak" | ""
    space: str = "code"  # "code" | "sram" | "eeprom" | "other"


@dataclass
class SymbolImportReport:
    """Сводка применения импортированных символов к `AnalysisDB`."""

    source: str
    fmt: str
    parsed_total: int = 0
    functions_applied: int = 0
    variables_applied: int = 0
    labels_applied: int = 0
    skipped: int = 0
    shadowed_by_user: int = 0
    warnings: List[str] = field(default_factory=list)

    def format_summary(self) -> str:
        lines = [
            f"Импорт символов ({self.fmt.upper()}) — {self.source}",
            f"Разобрано записей: {self.parsed_total} | слой: imported",
            f"Функций применено: {self.functions_applied} | переменных: {self.variables_applied} | меток: {self.labels_applied}",
            f"Пропущено: {self.skipped} | перекрыто ручным слоем [user]: {self.shadowed_by_user}",
        ]
        if self.warnings:
            lines.append("Предупреждения: " + "; ".join(self.warnings[:5]))
        return "\n".join(lines)


def _check_size(path: Path) -> int:
    sz = path.stat().st_size
    if sz > MAX_SYMBOL_FILE_BYTES:
        raise ValueError(f"Файл символов слишком велик ({sz} Б > {MAX_SYMBOL_FILE_BYTES} Б).")
    return sz


def detect_symbol_format(path: str | Path) -> str:
    """Определяет формат файла символов: `'elf'`, `'map'` или `'sym'`."""
    p = Path(path)
    _check_size(p)
    with p.open("rb") as f:
        head = f.read(4096)
    if head.startswith(_ELF_MAGIC):
        return "elf"
    ext = p.suffix.lower()
    if ext in (".elf", ".axf", ".out", ".o"):
        raise ValueError(f"Файл {p.name} не имеет заголовка ELF (\\x7fELF).")
    if ext == ".map":
        return "map"
    if ext in (".sym", ".syms", ".nm", ".txt"):
        return "sym"
    text = head.decode("utf-8", errors="ignore")
    if "Linker script and memory map" in text or "Memory Configuration" in text:
        return "map"
    return "sym"


def _map_address_space(addr: int, section: str, *, is_avr: bool) -> Tuple[int, str]:
    sec_low = (section or "").lower()
    if is_avr:
        if 0x00810000 <= addr <= 0x0081FFFF:
            return addr - 0x00810000, "eeprom"
        if 0x00800000 <= addr <= 0x0080FFFF:
            return addr - 0x00800000, "sram"
        if 0x00820000 <= addr <= 0x0084FFFF:
            return addr & 0xFFFF, "other"  # fuse/lock/signature
    if sec_low.startswith((".eeprom",)):
        return addr, "eeprom"
    if sec_low.startswith((".data", ".bss", ".noinit", ".ram")):
        return addr, "sram"
    if sec_low.startswith((".text", ".init", ".fini", ".progmem", ".rodata", ".vectors")):
        return addr, "code"
    return addr, "code"


def _read_cstr(buf: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode("utf-8", errors="replace")


def parse_elf_symbols(data: bytes, *, is_avr: bool = False) -> List[ImportedSymbol]:
    """Разбирает `.symtab` и `.dynsym` из байтов ELF32/ELF64 (LE/BE)."""
    if len(data) < 52 or not data.startswith(_ELF_MAGIC):
        raise ValueError("Некорректный заголовок ELF.")
    if len(data) > MAX_SYMBOL_FILE_BYTES:
        raise ValueError("Размер ELF превышает допустимый лимит.")

    ei_class = data[4]  # 1 = ELF32, 2 = ELF64
    ei_data = data[5]   # 1 = LE, 2 = BE
    if ei_class not in (1, 2):
        raise ValueError(f"Неподдерживаемый класс ELF: {ei_class}.")
    if ei_data not in (1, 2):
        raise ValueError(f"Неподдерживаемый порядок байт ELF: {ei_data}.")
    end = "<" if ei_data == 1 else ">"

    if ei_class == 1:
        e_machine, _ver, _entry, _phoff, e_shoff, _flags, _ehsz, _phent, _phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{end}HIIIIIHHHHHH", data, 18)
        )
        min_shent = 40
    else:
        if len(data) < 64:
            raise ValueError("Усечённый заголовок ELF64.")
        e_machine, _ver, _entry, _phoff, e_shoff, _flags, _ehsz, _phent, _phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{end}HIQQQIHHHHHH", data, 18)
        )
        min_shent = 64

    avr_mode = is_avr or (e_machine == 83)  # EM_AVR = 83
    is_arm = e_machine == 40  # EM_ARM = 40 (Thumb LSB bit 0)

    if e_shoff == 0 or e_shnum == 0:
        return []
    if e_shnum > MAX_ELF_SECTIONS:
        raise ValueError(f"Слишком много секций ELF ({e_shnum} > {MAX_ELF_SECTIONS}).")
    if e_shentsize < min_shent:
        raise ValueError(f"Некорректный размер заголовка секции ELF: {e_shentsize}.")
    if e_shoff + e_shnum * e_shentsize > len(data):
        raise ValueError("Таблица секций ELF выходит за пределы файла.")

    sections: List[Dict[str, int]] = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if ei_class == 1:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _align, sh_entsize = (
                struct.unpack_from(f"{end}IIIIIIIIII", data, off)
            )
        else:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _align, sh_entsize = (
                struct.unpack_from(f"{end}IIQQQQIIQQ", data, off)
            )
        sections.append({
            "name": sh_name, "type": sh_type, "flags": sh_flags,
            "addr": sh_addr, "offset": sh_offset, "size": sh_size,
            "link": sh_link, "info": sh_info, "entsize": sh_entsize,
        })

    shstrtab = b""
    if 0 <= e_shstrndx < e_shnum:
        ss = sections[e_shstrndx]
        if ss["offset"] + ss["size"] <= len(data):
            shstrtab = data[ss["offset"] : ss["offset"] + ss["size"]]

    sec_names = [_read_cstr(shstrtab, s["name"]) for s in sections]

    out: List[ImportedSymbol] = []
    seen: set[Tuple[int, str, str]] = set()
    sym_entry_min = 16 if ei_class == 1 else 24

    for sec in sections:
        if sec["type"] not in (_SHT_SYMTAB, _SHT_DYNSYM):
            continue
        entsz = sec["entsize"] or sym_entry_min
        if entsz < sym_entry_min:
            continue
        if sec["offset"] + sec["size"] > len(data):
            raise ValueError("Таблица символов ELF выходит за пределы файла.")
        if not (0 <= sec["link"] < e_shnum):
            continue
        str_sec = sections[sec["link"]]
        if str_sec["type"] != _SHT_STRTAB or str_sec["offset"] + str_sec["size"] > len(data):
            continue
        strtab = data[str_sec["offset"] : str_sec["offset"] + str_sec["size"]]

        count = sec["size"] // entsz
        if count > MAX_ELF_SYMBOLS:
            raise ValueError(f"Слишком много символов в ELF ({count} > {MAX_ELF_SYMBOLS}).")

        for j in range(count):
            pos = sec["offset"] + j * entsz
            if ei_class == 1:
                st_name, st_value, st_size, st_info, _other, st_shndx = struct.unpack_from(f"{end}IIIBBH", data, pos)
            else:
                st_name, st_info, _other, st_shndx, st_value, st_size = struct.unpack_from(f"{end}IBBHQQ", data, pos)

            st_type = st_info & 0x0F
            st_bind = st_info >> 4
            if st_type in (_STT_FILE, _STT_SECTION):
                continue
            if st_shndx in (_SHN_UNDEF, _SHN_COMMON) or st_shndx >= _SHN_LORESERVE:
                if st_shndx != _SHN_ABS:
                    continue
                if not avr_mode or not (0x00800000 <= st_value <= 0x0081FFFF):
                    continue

            raw_name = _read_cstr(strtab, st_name).strip()
            if not raw_name or raw_name.startswith(_IGNORED_PREFIXES):
                continue
            sec_name = sec_names[st_shndx] if st_shndx < e_shnum else ""
            if sec_name.startswith(_DEBUG_SECTIONS):
                continue

            mapped_addr, space = _map_address_space(st_value, sec_name, is_avr=avr_mode)
            if space == "other":
                continue
            if is_arm and st_type == _STT_FUNC and (mapped_addr & 1):
                mapped_addr &= ~1  # Сбрасываем Thumb-бит для адреса функции

            if st_type == _STT_FUNC:
                kind: SymbolKind = "function"
            elif st_type == _STT_OBJECT:
                kind = "global"
            elif st_type == _STT_NOTYPE:
                if space == "code":
                    kind = "label"
                elif space in ("sram", "eeprom"):
                    kind = "global"
                else:
                    continue
            else:
                continue

            bind_str = {_STB_LOCAL: "local", _STB_GLOBAL: "global", _STB_WEAK: "weak"}.get(st_bind, "")
            key = (mapped_addr, kind, raw_name)
            if key in seen:
                continue
            seen.add(key)
            out.append(ImportedSymbol(
                name=raw_name,
                address=mapped_addr,
                kind=kind,
                size=int(st_size),
                section=sec_name,
                binding=bind_str,
                space=space,
            ))

    return out


def parse_map_symbols(text: str, *, is_avr: bool = False) -> List[ImportedSymbol]:
    """Разбирает символы из GNU `ld` `.map` файла."""
    out: List[ImportedSymbol] = []
    seen: set[Tuple[int, str, str]] = set()
    cur_section = ""
    in_memory_map = False
    has_map_header = "Linker script and memory map" in text

    for line in text.splitlines():
        if "Linker script and memory map" in line:
            in_memory_map = True
            continue
        if has_map_header and not in_memory_map:
            continue
        if line.startswith(("OUTPUT(", "Cross Reference Table")):
            if in_memory_map and line.startswith("Cross Reference Table"):
                break
            continue
        m_sec = _MAP_SEC_RE.match(line)
        if m_sec:
            cur_section = m_sec.group(1)
            continue
        if cur_section.startswith(_DEBUG_SECTIONS):
            continue
        m_sym = _MAP_SYM_RE.match(line)
        if not m_sym:
            continue
        addr_raw = int(m_sym.group(1), 16)
        name = m_sym.group(2).strip()
        if not name or name.startswith(_IGNORED_PREFIXES) or name in ("PROVIDE", "ASSERT"):
            continue
        if name.startswith("__") and name.endswith(("_start", "_end", "_load_start", "_load_end", "_size")):
            continue
        mapped_addr, space = _map_address_space(addr_raw, cur_section, is_avr=is_avr)
        if space == "other":
            continue
        kind: SymbolKind = "function" if space == "code" else "global"
        key = (mapped_addr, kind, name)
        if key not in seen:
            seen.add(key)
            out.append(ImportedSymbol(name=name, address=mapped_addr, kind=kind, section=cur_section, space=space))
    return out


def parse_sym_symbols(text: str, *, is_avr: bool = False) -> List[ImportedSymbol]:
    """Разбирает `.sym` / `nm` (`addr [size] type name`) и `addr [= ] name`."""
    out: List[ImportedSymbol] = []
    seen: set[Tuple[int, str, str]] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        size = 0
        nm_type = ""
        m4 = _NM_4_RE.match(line)
        if m4:
            addr_raw = int(m4.group(1), 16)
            size = int(m4.group(2), 16)
            nm_type = m4.group(3)
            name = m4.group(4).strip()
        else:
            m3 = _NM_3_RE.match(line)
            if m3:
                addr_raw = int(m3.group(1), 16)
                nm_type = m3.group(2)
                name = m3.group(3).strip()
            else:
                me = _SYM_EQ_RE.match(line)
                if not me:
                    continue
                addr_raw = int(me.group(1), 16)
                name = me.group(2).strip()
                nm_type = "T"

        if not name or name.startswith(_IGNORED_PREFIXES):
            continue
        tu = nm_type.upper()
        if tu in ("U", "N"):
            continue
        if tu == "A" and not (is_avr and 0x00800000 <= addr_raw <= 0x0081FFFF):
            continue

        sec_hint = ".text" if tu in ("T", "W", "V", "I") else (".data" if tu in ("D", "B", "G", "S", "C", "A") else ".rodata")
        mapped_addr, space = _map_address_space(addr_raw, sec_hint, is_avr=is_avr)
        if space == "other":
            continue
        kind: SymbolKind = "function" if (tu in ("T", "W") and space == "code") else ("global" if space in ("sram", "eeprom") else "label")
        binding = "global" if nm_type.isupper() else "local"
        key = (mapped_addr, kind, name)
        if key not in seen:
            seen.add(key)
            out.append(ImportedSymbol(name=name, address=mapped_addr, kind=kind, size=size, section=sec_hint, binding=binding, space=space))
    return out


def import_symbols_file(path: str | Path, *, mcu_type: str = "atmega328p", fmt: str = "auto") -> Tuple[str, List[ImportedSymbol]]:
    """Читает `.elf`, `.map` или `.sym` и возвращает `(format_used, symbols)`."""
    p = Path(path)
    _check_size(p)
    prof = get_mcu_profile((mcu_type or "atmega328p").lower()) or {}
    is_avr = str(prof.get("architecture") or "avr").lower() == "avr"
    actual_fmt = detect_symbol_format(p) if fmt == "auto" else fmt.lower()
    if actual_fmt == "elf":
        return "elf", parse_elf_symbols(p.read_bytes(), is_avr=is_avr)
    if actual_fmt == "map":
        return "map", parse_map_symbols(p.read_text(encoding="utf-8", errors="replace"), is_avr=is_avr)
    if actual_fmt == "sym":
        return "sym", parse_sym_symbols(p.read_text(encoding="utf-8", errors="replace"), is_avr=is_avr)
    raise ValueError(f"Неподдерживаемый формат файла символов: {actual_fmt!r}.")


def sanitize_symbol_name(raw_name: str, fallback_prefix: str = "sym") -> Optional[str]:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", (raw_name or "").strip())
    cleaned = cleaned[:96]
    if not cleaned:
        return None
    if cleaned[0].isdigit():
        cleaned = f"{fallback_prefix}_{cleaned}"
    if is_valid_identifier(cleaned):
        return cleaned
    cand = f"{fallback_prefix}_{cleaned}"[:96]
    return cand if is_valid_identifier(cand) else None


def _guess_var_type(sym: ImportedSymbol) -> str:
    if sym.size == 1:
        return "uint8_t"
    if sym.size == 2:
        return "uint16_t"
    if sym.size == 4:
        return "uint32_t"
    if sym.size == 8:
        return "uint64_t"
    if sym.size > 1 and sym.size <= 4096:
        return f"uint8_t[{sym.size}]"
    return "uint8_t"


def apply_imported_symbols(
    db: AnalysisDB,
    symbols: Sequence[ImportedSymbol],
    *,
    source_name: str = "import",
    fmt: str = "sym",
    replace_imported: bool = False,
) -> SymbolImportReport:
    """Применяет импортированные символы к `AnalysisDB` в слой `'imported'` одной транзакцией."""
    rep = SymbolImportReport(source=source_name, fmt=fmt, parsed_total=len(symbols))
    with db.transaction(f"Импорт символов ({fmt}) из {source_name}", layer="imported"):
        if replace_imported:
            db.clear_layer("imported")

        # Сортируем так, чтобы функции и глобальные символы шли раньше локальных меток на том же адресе
        order = {"function": 0, "global": 1, "label": 2}
        ordered = sorted(symbols, key=lambda s: (s.address, order.get(s.kind, 9), 0 if s.binding == "global" else 1, s.name))
        used_func_addrs: set[int] = set()

        for sym in ordered:
            if sym.address < 0:
                rep.skipped += 1
                continue
            clean = sanitize_symbol_name(sym.name, fallback_prefix="fn" if sym.kind == "function" else "sym")
            if not clean:
                rep.skipped += 1
                continue
            rationale_parts = [f"источник: {source_name} ({fmt})"]
            if clean != sym.name:
                rationale_parts.append(f"оригинал: {sym.name}")
            if sym.section:
                rationale_parts.append(f"секция: {sym.section}")
            if sym.size:
                rationale_parts.append(f"размер: {sym.size} Б")
            if sym.space == "eeprom":
                rationale_parts.append("пространство: EEPROM")
            rationale = ", ".join(rationale_parts)

            _, addr_hex = normalize_address(sym.address)
            try:
                if sym.kind == "function":
                    if sym.address in used_func_addrs:
                        rep.skipped += 1
                        continue
                    used_func_addrs.add(sym.address)
                    if addr_hex not in db.functions:
                        db._mutate(
                            "functions",
                            addr_hex,
                            FunctionRecord(
                                address=sym.address,
                                address_hex=addr_hex,
                                original_name=clean,
                                size=sym.size if sym.size > 0 else None,
                                is_entry=(clean in ("reset_handler", "main") or clean.startswith(("ISR_", "__vector_"))),
                            ),
                            f"Register imported function {clean}",
                            "imported",
                        )
                    res = db.set_function_name(
                        addr_hex, clean, layer="imported", author=source_name, rationale=rationale, confidence=1.0
                    )
                    rep.functions_applied += 1
                    if res.get("shadowed_by") == "user":
                        rep.shadowed_by_user += 1
                elif sym.kind == "global":
                    vtype = _guess_var_type(sym)
                    scope = "eeprom" if sym.space == "eeprom" else ""
                    res = db.set_variable_name(
                        addr_hex,
                        clean,
                        scope=scope,
                        kind="global",
                        var_type=vtype,
                        layer="imported",
                        author=source_name,
                        rationale=rationale,
                        confidence=1.0,
                    )
                    rep.variables_applied += 1
                    if res.get("shadowed_by") == "user":
                        rep.shadowed_by_user += 1
                else:
                    if sym.address in used_func_addrs:
                        rep.skipped += 1
                        continue
                    res = db.set_variable_name(
                        addr_hex,
                        clean,
                        kind="label",
                        layer="imported",
                        author=source_name,
                        rationale=rationale,
                        confidence=0.9,
                    )
                    rep.labels_applied += 1
                    if res.get("shadowed_by") == "user":
                        rep.shadowed_by_user += 1
            except ValueError as exc:
                rep.skipped += 1
                if len(rep.warnings) < 10:
                    rep.warnings.append(f"{sym.name}@{addr_hex}: {exc}")

    return rep
