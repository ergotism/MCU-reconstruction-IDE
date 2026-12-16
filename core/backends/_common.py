"""Общие утилиты для многоархитектурных бэкендов дизассемблирования."""

from __future__ import annotations

import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.hex_utils import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_SPAN_BYTES,
    check_file_size,
    is_hex_path,
    load_intel_hex,
)

SUBPROCESS_TIMEOUT_SEC = 90

# Мнемоники вызовов подпрограмм по архитектурам
CALL_MNEMONICS: Dict[str, frozenset[str]] = {
    "avr": frozenset({"call", "rcall"}),
    "arm": frozenset({"bl", "blx"}),
    "riscv": frozenset({"jal", "call"}),
    "ppc": frozenset({"bl"}),
    "tricore": frozenset({"call", "calla", "calli", "fcall", "fcalla"}),
}


def win_creation_flags() -> int:
    return 0x08000000 if sys.platform == "win32" else 0


def format_addr(addr: int, address_bits: int = 32) -> str:
    width = 4 if (address_bits <= 16 and addr <= 0xFFFF) else 8
    return f"0x{addr:0{width}X}"


def load_firmware_segments(
    firmware_path: Path,
    default_base_addr: int = 0,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_span_bytes: int = DEFAULT_MAX_SPAN_BYTES,
) -> List[Tuple[str, int, bytes]]:
    """
    Загружает прошивку (.hex/.bin) в список `[(section_name, start_addr, raw_bytes), ...]`.
    Для сырых `.bin` применяется `default_base_addr` из профиля МК (напр. 0x08000000 для STM32).
    """
    p = Path(firmware_path)
    if not p.is_file():
        raise FileNotFoundError(f"Файл прошивки не найден: {p}")

    if is_hex_path(p):
        ih, segs = load_intel_hex(p, max_file_bytes=max_file_bytes, max_span_bytes=max_span_bytes)
        out: List[Tuple[str, int, bytes]] = []
        single = len(segs) == 1
        for idx, (start, end) in enumerate(segs):
            name = ".text" if single else f".seg_{idx}"
            raw = bytes(ih.tobinstr(start=start, end=end - 1))
            out.append((name, int(start), raw))
        return out

    size = check_file_size(p, max_file_bytes=max_span_bytes)
    if size == 0:
        return []
    return [(".text", int(default_base_addr), p.read_bytes())]


def parse_cortex_m_vector_table(
    raw_bytes: bytes,
    base_addr: int,
    core_vectors: Dict[int, str],
) -> Tuple[Optional[int], Dict[int, str], List[Dict[str, Any]]]:
    """
    Извлекает Initial SP и адреса обработчиков из таблицы векторов ARM Cortex-M
    (снимая младший Thumb-бит LSB `& ~1`).
    Возвращает `(initial_sp, vector_table_by_slot, entry_points)`.
    """
    if len(raw_bytes) < 8:
        return None, {}, []

    initial_sp = struct.unpack_from("<I", raw_bytes, 0)[0]
    vtable: Dict[int, str] = {base_addr: f"Initial_SP=0x{initial_sp:08X}"}
    entries: List[Dict[str, Any]] = []
    seen_targets: set[int] = set()

    for offset, name in sorted(core_vectors.items()):
        if offset == 0 or offset + 4 > len(raw_bytes):
            continue
        raw_ptr = struct.unpack_from("<I", raw_bytes, offset)[0]
        if raw_ptr in (0, 0xFFFF_FFFF):
            continue
        target = raw_ptr & ~1
        vtable[base_addr + offset] = f"{name} -> 0x{target:08X}"
        if target not in seen_targets:
            seen_targets.add(target)
            entries.append({
                "name": name,
                "address": target,
                "address_hex": f"0x{target:08X}",
            })
    return initial_sp, vtable, entries


def build_generic_asm_result(
    *,
    backend_id: str,
    source_name: str,
    mcu_type: str,
    profile: Dict[str, Any],
    segments: List[Dict[str, Any]],
    instructions: List[Tuple[int, str, str, str, str]],  # (addr, bytes_hex, mnem, ops, seg_name)
    call_targets: Dict[int, List[int]],
    entry_points: Optional[List[Dict[str, Any]]] = None,
    vector_table: Optional[Dict[int, str]] = None,
    read_only: bool = True,
    extra_header: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Собирает единый структурированный словарь результата `disassemble()`."""
    arch = str(profile.get("architecture", "unknown"))
    addr_bits = int(profile.get("address_bits", 32))
    endian = str(profile.get("endianness", "little"))
    entries = list(entry_points or [])
    vtable = dict(vector_table or {})

    labels: Dict[int, str] = {}
    used_names: set[str] = set()
    for ep in entries:
        addr = int(ep["address"])
        nm = str(ep["name"])
        if nm in used_names:
            nm = f"{nm}_{addr:x}"
        labels[addr] = nm
        used_names.add(nm)

    functions: List[Dict[str, Any]] = []
    for target in sorted(call_targets):
        if target not in labels:
            width = 4 if addr_bits <= 16 and target <= 0xFFFF else 8
            nm = f"sub_{target:0{width}x}"
            labels[target] = nm
            used_names.add(nm)

    func_addrs = sorted(labels)

    def _enclosing(insn_addr: int) -> str:
        owner = None
        for fa in func_addrs:
            if fa <= insn_addr:
                owner = labels[fa]
            else:
                break
        return owner or format_addr(insn_addr, addr_bits)

    call_graph: List[Tuple[str, str]] = []
    callees_by_fn: Dict[str, List[str]] = {}
    for target, callers in sorted(call_targets.items()):
        callee = labels[target]
        for caller_addr in callers:
            caller = _enclosing(caller_addr)
            call_graph.append((caller, callee))
            lst = callees_by_fn.setdefault(caller, [])
            if callee not in lst:
                lst.append(callee)

    for target in sorted(call_targets):
        nm = labels[target]
        if any(int(ep["address"]) == target for ep in entries):
            continue
        functions.append({
            "name": nm,
            "address": target,
            "address_hex": format_addr(target, addr_bits),
            "callers": [format_addr(c, addr_bits) for c in call_targets[target]],
            "callees": callees_by_fn.get(nm, []),
        })

    # Если точек входа нет, но есть инструкции — добавляем первую инструкцию как entry
    if not entries and not functions and instructions:
        first_addr = instructions[0][0]
        labels[first_addr] = "entry_point"
        entries.append({
            "name": "entry_point",
            "address": first_addr,
            "address_hex": format_addr(first_addr, addr_bits),
        })

    asm_lines = [
        "; ==========================================================================",
        f"; DISASSEMBLY LISTING ({backend_id.upper()} | {'READ-ONLY' if read_only else 'ROUND-TRIP'})",
        f"; Source: {source_name}",
        f"; Target: {profile.get('name', mcu_type)} ({arch}, {endian}-endian)",
        "; ==========================================================================",
    ]
    if extra_header:
        asm_lines.extend(extra_header)
    for seg in segments:
        asm_lines.append(
            f"; @section {seg['name']} {format_addr(int(seg['start']), addr_bits)}"
            f"  ; size={int(seg['end']) - int(seg['start'])} bytes"
        )
    asm_lines.append("")

    cur_seg = None
    for addr, raw_hex, mnem, ops, seg_name in instructions:
        if seg_name != cur_seg:
            asm_lines.append(f'.section {seg_name},"ax",@progbits')
            cur_seg = seg_name
        if addr in labels:
            asm_lines.append(f"\n{labels[addr]}:")
        addr_str = format_addr(addr, addr_bits)
        if ops:
            asm_lines.append(f"    {mnem} {ops}  ; {addr_str}: {raw_hex}")
        else:
            asm_lines.append(f"    {mnem}  ; {addr_str}: {raw_hex}")

    base_addr = int(segments[0]["start"]) if segments else 0
    return {
        "backend_id": backend_id,
        "architecture": arch,
        "read_only": read_only,
        "asm_text": "\n".join(asm_lines) + "\n",
        "vector_table": vtable,
        "labels": {format_addr(a, addr_bits): nm for a, nm in sorted(labels.items())},
        "functions": functions,
        "entry_points": entries,
        "call_graph": call_graph,
        "segments": segments,
        "base_addr": base_addr,
        "stats": {
            "instructions": len(instructions),
            "raw_data_words": 0,
            "total_entries": len(instructions),
            "vectors_found": len(vtable),
            "functions_found": len(functions),
        },
    }
