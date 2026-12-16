"""
Безопасная загрузка и проверка файлов прошивок (Intel HEX и сырых BIN).

Предотвращает исчерпание памяти (OOM/DoS) на разреженных Intel HEX файлах
(например, с разрывом адресов от 0x00000000 до 0x7FFFFFFF) за счёт проверки
размера файла и диапазона сегментов до материализации плоского буфера.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

try:
    from intelhex import IntelHex, IntelHexError
    HAS_INTELHEX = True
except ImportError:
    IntelHex = None  # type: ignore[assignment]
    IntelHexError = Exception  # type: ignore[assignment,misc]
    HAS_INTELHEX = False

HEX_EXTENSIONS = frozenset({".hex", ".ihx", ".ihex"})
DEFAULT_MAX_FILE_BYTES = 64 * 1024 * 1024   # 64 МБ на сам файл
DEFAULT_MAX_SPAN_BYTES = 16 * 1024 * 1024   # 16 МБ на плоский образ памяти
DEFAULT_MAX_POPULATED_BYTES = 32 * 1024 * 1024


@dataclass(frozen=True)
class FirmwareImage:
    """Каноническое представление образа прошивки."""

    is_hex: bool
    segments: List[Tuple[int, int]]          # Полуинтервалы [(start, end), ...]
    base_addr: int
    total_populated: int
    span: int
    byte_map: Optional[Dict[int, int]] = None  # Заполняется для Intel HEX
    raw_bytes: Optional[bytes] = None          # Заполняется для плоского BIN


def is_hex_path(path: Union[str, Path]) -> bool:
    """Возвращает True, если расширение файла соответствует Intel HEX."""
    return Path(path).suffix.lower() in HEX_EXTENSIONS


def check_file_size(path: Path, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES) -> int:
    """Проверяет существование обычного файла и его размер."""
    if not path.is_file():
        raise FileNotFoundError(f"Файл прошивки не найден: {path}")
    size = path.stat().st_size
    if size > max_file_bytes:
        raise ValueError(
            f"Размер файла ({size} байт) превышает допустимый лимит ({max_file_bytes} байт)."
        )
    return size


def load_intel_hex(
    path: Union[str, Path],
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_span_bytes: Optional[int] = None,
    max_populated_bytes: int = DEFAULT_MAX_POPULATED_BYTES,
) -> Tuple["IntelHex", List[Tuple[int, int]]]:
    """
    Загружает Intel HEX с проверкой лимитов размера файла, числа байт и (опционально)
    адресного диапазона ДО материализации плоского буфера.
    """
    if not HAS_INTELHEX or IntelHex is None:
        raise RuntimeError("Библиотека intelhex не установлена. Выполните: pip install intelhex")

    p = Path(path)
    check_file_size(p, max_file_bytes=max_file_bytes)

    ih = IntelHex()
    ih.loadhex(str(p))

    segments = [(int(s), int(e)) for s, e in ih.segments()]
    if not segments:
        return ih, []

    total_populated = sum(e - s for s, e in segments)
    if total_populated > max_populated_bytes:
        raise ValueError(
            f"Intel HEX содержит слишком много данных ({total_populated} байт, "
            f"лимит {max_populated_bytes} байт)."
        )

    span = segments[-1][1] - segments[0][0]
    if max_span_bytes is not None and span > max_span_bytes:
        raise ValueError(
            f"Адресный диапазон Intel HEX ({span} байт, "
            f"0x{segments[0][0]:X}..0x{segments[-1][1] - 1:X}) превышает допустимый "
            f"лимит {max_span_bytes} байт. Файл разрежен или повреждён."
        )

    return ih, segments


def hex_to_flat_bytes(
    path: Union[str, Path],
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_span_bytes: int = DEFAULT_MAX_SPAN_BYTES,
    padding: int = 0xFF,
) -> Tuple[bytes, int, List[Tuple[int, int]]]:
    """
    Конвертирует Intel HEX в плоский массив байт, начиная с minaddr (segments[0][0]),
    безопасно проверяя лимит адресного разрыва.
    Возвращает: (flat_bytes, base_addr, segments).
    """
    ih, segments = load_intel_hex(
        path,
        max_file_bytes=max_file_bytes,
        max_span_bytes=max_span_bytes,
    )
    if not segments:
        return b"", 0, []

    base_addr = segments[0][0]
    end_addr = segments[-1][1]
    ih.padding = padding & 0xFF
    flat = bytes(ih.tobinstr(start=base_addr, end=end_addr - 1))
    return flat, base_addr, segments


def load_firmware_image(
    source: Union[str, Path, bytes, bytearray],
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_span_bytes: Optional[int] = DEFAULT_MAX_SPAN_BYTES,
    max_populated_bytes: int = DEFAULT_MAX_POPULATED_BYTES,
) -> FirmwareImage:
    """
    Загружает образ прошивки из .hex/.ihx/.ihex, сырого .bin или bytes.
    Для HEX возвращает разреженную карту addr -> byte без аллокации пустых дыр.
    """
    if isinstance(source, (bytes, bytearray)):
        raw = bytes(source)
        if len(raw) > max_file_bytes:
            raise ValueError(
                f"Размер буфера ({len(raw)} байт) превышает лимит ({max_file_bytes} байт)."
            )
        segs = [(0, len(raw))] if raw else []
        return FirmwareImage(
            is_hex=False,
            segments=segs,
            base_addr=0,
            total_populated=len(raw),
            span=len(raw),
            raw_bytes=raw,
        )

    p = Path(source)
    if is_hex_path(p):
        ih, segments = load_intel_hex(
            p,
            max_file_bytes=max_file_bytes,
            max_span_bytes=max_span_bytes,
            max_populated_bytes=max_populated_bytes,
        )
        if not segments:
            return FirmwareImage(
                is_hex=True,
                segments=[],
                base_addr=0,
                total_populated=0,
                span=0,
                byte_map={},
            )
        raw_dict = ih.todict()
        byte_map = {int(k): int(v) for k, v in raw_dict.items() if isinstance(k, int)}
        base_addr = segments[0][0]
        span = segments[-1][1] - base_addr
        return FirmwareImage(
            is_hex=True,
            segments=segments,
            base_addr=base_addr,
            total_populated=len(byte_map),
            span=span,
            byte_map=byte_map,
        )

    check_file_size(p, max_file_bytes=max_file_bytes)
    raw = p.read_bytes()
    segs = [(0, len(raw))] if raw else []
    return FirmwareImage(
        is_hex=False,
        segments=segs,
        base_addr=0,
        total_populated=len(raw),
        span=len(raw),
        raw_bytes=raw,
    )


def canonical_image_sha256(image: FirmwareImage) -> str:
    """
    Вычисляет канонический SHA-256 (в нижнем регистре) по декодированным байтам.
    Для плоского бинарника или непрерывного HEX с адреса 0x0000 совпадает с SHA-256
    соответствующего .bin файла. Для разреженного/смещённого HEX кодирует сегменты.
    """
    hasher = hashlib.sha256()
    if not image.is_hex:
        hasher.update(image.raw_bytes or b"")
        return hasher.hexdigest()

    if not image.segments or not image.byte_map:
        return hasher.hexdigest()

    # Непрерывный образ, начинающийся с 0x0000 -> совпадает с плоским .bin
    if len(image.segments) == 1 and image.segments[0][0] == 0:
        start, end = image.segments[0]
        hasher.update(bytes(image.byte_map[a] for a in range(start, end)))
        return hasher.hexdigest()

    # Смещённый или разреженный образ: включаем заголовки сегментов
    hasher.update(b"MCUIDE-SEG-V1\x00")
    for start, end in image.segments:
        hasher.update(struct.pack("<QQ", start, end - start))
        hasher.update(bytes(image.byte_map[a] for a in range(start, end)))
    return hasher.hexdigest()
