"""
Инспектор бинарного образа прошивки: чтение сырых байт, извлечение строк (ASCII / UTF-16)
и расчёт энтропии Шеннона по блокам и сегментам.

Используется как виджетами GUI (Strings, Hex & Энтропия), так и внутренним
AI-агентом (инструменты `list_strings` и `read_bytes`).
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple, Union

from core.backends._common import load_firmware_segments
from core.mcu_profiles import get_mcu_profile

StringEncoding = Literal["ascii", "utf-16le", "utf-16be"]
EntropyClass = Literal["empty", "text", "code_or_data", "dense", "high_entropy"]


@dataclass(frozen=True)
class ExtractedString:
    address: int
    address_hex: str
    encoding: StringEncoding
    text: str
    length: int
    section: str


@dataclass(frozen=True)
class EntropyBlock:
    address: int
    address_hex: str
    size: int
    entropy: float        # 0.0 .. 8.0 бит/байт
    empty_ratio: float    # доля байт 0x00 или 0xFF
    classification: EntropyClass
    section: str


def _fmt_addr(addr: int, address_bits: int = 32) -> str:
    width = 4 if (address_bits <= 16 and addr <= 0xFFFF) else 8
    return f"0x{addr:0{width}X}"


def shannon_entropy(data: bytes) -> float:
    """Вычисляет энтропию Шеннона (0.0 .. 8.0 бит/байт)."""
    n = len(data)
    if n == 0:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return max(0.0, min(8.0, ent))


def _classify_block(data: bytes, entropy: float) -> Tuple[float, EntropyClass]:
    n = len(data)
    if n == 0:
        return 1.0, "empty"
    empty_cnt = data.count(0x00) + data.count(0xFF)
    empty_ratio = empty_cnt / n
    if empty_ratio >= 0.95 or entropy < 0.25:
        return empty_ratio, "empty"
    if entropy >= 7.2 and n >= 32:
        return empty_ratio, "high_entropy"
    printable = sum(1 for b in data if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D))
    if printable / n >= 0.85 and entropy <= 5.8:
        return empty_ratio, "text"
    if entropy >= 6.4:
        return empty_ratio, "dense"
    return empty_ratio, "code_or_data"


def _is_printable_ascii(b: int) -> bool:
    return 0x20 <= b <= 0x7E


class BinaryInspector:
    """Read-only кэшированный доступ к сегментам, строкам и энтропии прошивки."""

    def __init__(
        self,
        segments: List[Tuple[str, int, bytes]],
        *,
        address_bits: int = 32,
        endianness: str = "little",
        source_name: str = "",
    ):
        self.segments: List[Tuple[str, int, bytes]] = sorted(segments, key=lambda s: s[1])
        self.address_bits = int(address_bits)
        self.endianness = "big" if endianness == "big" else "little"
        self.source_name = source_name
        self._strings_cache: Dict[Tuple[int, bool, bool], List[ExtractedString]] = {}

    @classmethod
    def from_file(
        cls,
        firmware_path: Union[str, Path],
        mcu_type: str = "atmega328p",
    ) -> "BinaryInspector":
        prof = get_mcu_profile(mcu_type) or {}
        base_addr = int(prof.get("default_base_addr", 0))
        addr_bits = int(prof.get("address_bits", 32))
        endian = str(prof.get("endianness", "little"))
        p = Path(firmware_path)
        segs = load_firmware_segments(p, default_base_addr=base_addr)
        return cls(segs, address_bits=addr_bits, endianness=endian, source_name=p.name)

    @property
    def total_bytes(self) -> int:
        return sum(len(raw) for _, _, raw in self.segments)

    def segments_summary(self) -> List[Dict[str, Any]]:
        out = []
        for name, start, raw in self.segments:
            out.append({
                "name": name,
                "start": start,
                "start_hex": _fmt_addr(start, self.address_bits),
                "end": start + len(raw),
                "end_hex": _fmt_addr(start + len(raw), self.address_bits),
                "size": len(raw),
            })
        return out

    def find_segment(self, address: int) -> Optional[Tuple[str, int, bytes]]:
        for seg in self.segments:
            _, start, raw = seg
            if start <= address < start + len(raw):
                return seg
        return None

    def read_bytes(self, address: int, length: int = 64, *, max_length: int = 4096) -> Dict[str, Any]:
        """Читает до `max_length` байт, начиная с `address`, внутри одного сегмента."""
        if length < 1:
            raise ValueError("length должен быть >= 1.")
        req_len = min(int(length), int(max_length))
        addr = int(address)

        seg = self.find_segment(addr)
        if seg is None:
            raise ValueError(
                f"Адрес {_fmt_addr(addr, self.address_bits)} не попадает ни в один загруженный сегмент."
            )
        sec_name, start, raw = seg
        offset = addr - start
        chunk = raw[offset : offset + req_len]
        ascii_preview = "".join(chr(b) if _is_printable_ascii(b) else "." for b in chunk)
        return {
            "address": addr,
            "address_hex": _fmt_addr(addr, self.address_bits),
            "section": sec_name,
            "requested": req_len,
            "length": len(chunk),
            "partial": len(chunk) < req_len,
            "data": chunk,
            "hex": chunk.hex(" ").upper(),
            "ascii": ascii_preview,
        }

    @staticmethod
    def decode_integers(data: bytes, fmt: Literal["u16le", "u16be", "u32le", "u32be"]) -> List[int]:
        spec = {
            "u16le": ("<H", 2),
            "u16be": (">H", 2),
            "u32le": ("<I", 4),
            "u32be": (">I", 4),
        }[fmt]
        code, width = spec
        count = len(data) // width
        return [struct.unpack_from(code, data, i * width)[0] for i in range(count)]

    def format_hex_dump(self, start_address: int, length: int = 1024, bytes_per_line: int = 16) -> str:
        """Форматирует классический hex+ASCII дамп для отображения в GUI."""
        info = self.read_bytes(start_address, length=length, max_length=16384)
        data: bytes = info["data"]
        base = info["address"]
        width = 4 if (self.address_bits <= 16 and base + len(data) <= 0xFFFF) else 8
        lines: List[str] = []
        for off in range(0, len(data), bytes_per_line):
            row = data[off : off + bytes_per_line]
            hex_parts = [f"{b:02X}" for b in row]
            if len(hex_parts) < bytes_per_line:
                hex_parts.extend(["  "] * (bytes_per_line - len(hex_parts)))
            left = " ".join(hex_parts[: bytes_per_line // 2])
            right = " ".join(hex_parts[bytes_per_line // 2 :])
            asc = "".join(chr(b) if _is_printable_ascii(b) else "." for b in row)
            lines.append(f"{base + off:0{width}X}  {left}  {right}  |{asc}|")
        return "\n".join(lines)

    def extract_strings(
        self,
        *,
        min_len: int = 4,
        include_utf16le: bool = True,
        include_utf16be: Optional[bool] = None,
        max_strings: int = 5000,
    ) -> List[ExtractedString]:
        """Извлекает печатные ASCII и UTF-16 строки с адресами (результат кэшируется)."""
        ml = max(2, min(64, int(min_len)))
        use_be = (self.endianness == "big") if include_utf16be is None else bool(include_utf16be)
        use_le = bool(include_utf16le)
        cache_key = (ml, use_le, use_be)
        cached = self._strings_cache.get(cache_key)
        if cached is not None:
            return cached[:max_strings]

        found: List[ExtractedString] = []
        seen: set[Tuple[int, str]] = set()
        hard_cap = 20_000

        for sec_name, start, raw in self.segments:
            n = len(raw)

            # 1) ASCII
            i = 0
            while i < n and len(found) < hard_cap:
                if _is_printable_ascii(raw[i]):
                    j = i + 1
                    while j < n and _is_printable_ascii(raw[j]) and (j - i) < 256:
                        j += 1
                    if j - i >= ml:
                        text = raw[i:j].decode("ascii", errors="replace")
                        addr = start + i
                        if (addr, "ascii") not in seen:
                            seen.add((addr, "ascii"))
                            found.append(ExtractedString(
                                address=addr,
                                address_hex=_fmt_addr(addr, self.address_bits),
                                encoding="ascii",
                                text=text,
                                length=len(text),
                                section=sec_name,
                            ))
                    i = j + 1
                else:
                    i += 1

            # 2) UTF-16LE (печатный ASCII в младшем байте, 0x00 в старшем)
            if use_le:
                i = 0
                while i + 1 < n and len(found) < hard_cap:
                    if _is_printable_ascii(raw[i]) and raw[i + 1] == 0x00:
                        j = i + 2
                        chars = [chr(raw[i])]
                        while j + 1 < n and _is_printable_ascii(raw[j]) and raw[j + 1] == 0x00 and len(chars) < 256:
                            chars.append(chr(raw[j]))
                            j += 2
                        if len(chars) >= ml:
                            text = "".join(chars)
                            addr = start + i
                            if (addr, "utf-16le") not in seen:
                                seen.add((addr, "utf-16le"))
                                found.append(ExtractedString(
                                    address=addr,
                                    address_hex=_fmt_addr(addr, self.address_bits),
                                    encoding="utf-16le",
                                    text=text,
                                    length=len(text),
                                    section=sec_name,
                                ))
                        i = j
                    else:
                        i += 1

            # 3) UTF-16BE (0x00 в старшем байте, печатный ASCII в младшем)
            if use_be:
                i = 0
                while i + 1 < n and len(found) < hard_cap:
                    if raw[i] == 0x00 and _is_printable_ascii(raw[i + 1]):
                        j = i + 2
                        chars = [chr(raw[i + 1])]
                        while j + 1 < n and raw[j] == 0x00 and _is_printable_ascii(raw[j + 1]) and len(chars) < 256:
                            chars.append(chr(raw[j + 1]))
                            j += 2
                        if len(chars) >= ml:
                            text = "".join(chars)
                            addr = start + i
                            if (addr, "utf-16be") not in seen:
                                seen.add((addr, "utf-16be"))
                                found.append(ExtractedString(
                                    address=addr,
                                    address_hex=_fmt_addr(addr, self.address_bits),
                                    encoding="utf-16be",
                                    text=text,
                                    length=len(text),
                                    section=sec_name,
                                ))
                        i = j
                    else:
                        i += 1

        found.sort(key=lambda s: (s.address, s.encoding))
        self._strings_cache[cache_key] = found
        return found[:max_strings]

    def compute_entropy(
        self,
        *,
        block_size: int = 256,
        max_blocks: int = 1024,
    ) -> Dict[str, Any]:
        """Рассчитывает энтропию по блокам (авто-масштабируя `block_size` для больших образов)."""
        total = self.total_bytes
        if total == 0:
            return {"block_size": block_size, "blocks": [], "segments": [], "overall_avg": 0.0}

        eff_bs = max(16, int(block_size))
        if total // eff_bs > max_blocks:
            eff_bs = max(eff_bs, math.ceil(total / max_blocks))

        blocks: List[EntropyBlock] = []
        seg_summaries: List[Dict[str, Any]] = []
        weighted_sum = 0.0

        for sec_name, start, raw in self.segments:
            seg_ent_list: List[float] = []
            seg_empty_bytes = 0
            seg_high_bytes = 0

            for off in range(0, len(raw), eff_bs):
                chunk = raw[off : off + eff_bs]
                ent = shannon_entropy(chunk)
                empty_ratio, cls_name = _classify_block(chunk, ent)
                addr = start + off
                blocks.append(EntropyBlock(
                    address=addr,
                    address_hex=_fmt_addr(addr, self.address_bits),
                    size=len(chunk),
                    entropy=round(ent, 3),
                    empty_ratio=round(empty_ratio, 3),
                    classification=cls_name,
                    section=sec_name,
                ))
                seg_ent_list.append(ent)
                weighted_sum += ent * len(chunk)
                if cls_name == "empty":
                    seg_empty_bytes += len(chunk)
                elif cls_name == "high_entropy":
                    seg_high_bytes += len(chunk)

            avg_e = sum(seg_ent_list) / len(seg_ent_list) if seg_ent_list else 0.0
            max_e = max(seg_ent_list) if seg_ent_list else 0.0
            empty_pct = (seg_empty_bytes / len(raw)) * 100.0 if raw else 0.0
            high_pct = (seg_high_bytes / len(raw)) * 100.0 if raw else 0.0
            seg_summaries.append({
                "name": sec_name,
                "start_hex": _fmt_addr(start, self.address_bits),
                "size": len(raw),
                "avg_entropy": round(avg_e, 3),
                "max_entropy": round(max_e, 3),
                "empty_percent": round(empty_pct, 1),
                "high_entropy_percent": round(high_pct, 1),
                "likely_packed_or_encrypted": bool((len(raw) - seg_empty_bytes) >= 256 and (avg_e >= 7.2 or high_pct >= 50.0)),
            })

        overall = weighted_sum / total if total else 0.0
        return {
            "block_size": eff_bs,
            "blocks": blocks,
            "segments": seg_summaries,
            "overall_avg": round(overall, 3),
        }
