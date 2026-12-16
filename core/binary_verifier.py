"""
Модуль побитовой верификации (Bit-Exact Verification #1).
Сравнивает декодированные образы прошивок (.hex/.ihx/.ihex, .bin, bytes) без
аллокации пустых дыр в разреженных Intel HEX и с ограничением числа хранимых
расхождений в памяти.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent

from core.hex_utils import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_POPULATED_BYTES,
    DEFAULT_MAX_SPAN_BYTES,
    FirmwareImage,
    canonical_image_sha256,
    load_firmware_image,
)

DEFAULT_MAX_MISMATCHES = 1000


def _popcount_byte(value: int) -> int:
    return value.bit_count()


def _format_address(addr: int) -> str:
    width = 4 if addr <= 0xFFFF else 8
    return f"0x{addr:0{width}X}"


def _build_report(result: Dict[str, Any]) -> str:
    if result["is_exact_match"]:
        return (
            "============================================================\n"
            "  BIT-EXACT VERIFICATION #1: 100% MATCH SUCCESSFUL\n"
            "============================================================\n"
            f"  Binary Size:           {result['orig_size']} bytes\n"
            f"  Original SHA-256:      {result['sha256_original']}\n"
            f"  Reconstructed SHA-256: {result['sha256_reassembled']}\n"
            "  Discrepancies:         0 bytes (0.00%)\n"
            "  Status:                PASS (Bit-for-bit identical)\n"
            "============================================================"
        )

    diff_lines = [
        "============================================================",
        "  BIT-EXACT VERIFICATION #1: MISMATCH DETECTED",
        "============================================================",
        f"  Original Size:      {result['orig_size']} bytes | SHA-256: {result['sha256_original']}",
        f"  Reconstructed Size: {result['recon_size']} bytes | SHA-256: {result['sha256_reassembled']}",
        f"  Mismatched Bytes:   {result['mismatched_bytes']} / {result['total_bytes']}",
        f"  Bit Match:          {result['match_percent_bits']:.4f}% "
        f"({result['matching_bits']} / {result['total_bits']} bits)",
        "------------------------------------------------------------",
        "  Address     Original    Rebuilt     XOR Mask    Reason",
        "------------------------------------------------------------",
    ]
    for m in result["mismatches"][:20]:
        diff_lines.append(
            f"  {m['address']:<10}  {m['orig_hex']:<10}  {m['recon_hex']:<10}  "
            f"{m['xor_mask']:<10}  {m['reason']}"
        )
    remaining = result["mismatched_bytes"] - min(len(result["mismatches"]), 20)
    if remaining > 0:
        diff_lines.append(f"  ... и ещё {remaining} несовпадающих байт.")
    diff_lines.append("============================================================")
    return "\n".join(diff_lines)


def _compare_images(
    orig: FirmwareImage,
    recon: FirmwareImage,
    max_mismatches: int = DEFAULT_MAX_MISMATCHES,
) -> Dict[str, Any]:
    hash_orig = canonical_image_sha256(orig)
    hash_recon = canonical_image_sha256(recon)

    mismatches: List[Dict[str, Any]] = []
    mismatched_bytes = 0
    mismatched_bits = 0

    def record_mismatch(addr: int, b_o: Optional[int], b_r: Optional[int], reason: str) -> None:
        nonlocal mismatched_bytes, mismatched_bits
        mismatched_bytes += 1
        xor_int = (b_o ^ b_r) if (b_o is not None and b_r is not None) else 0xFF
        mismatched_bits += _popcount_byte(xor_int)
        if len(mismatches) < max_mismatches:
            xor_bin = f"{xor_int:08b}"
            mismatches.append({
                "offset": addr,
                "address": _format_address(addr),
                "orig_byte": b_o,
                "recon_byte": b_r,
                "orig_hex": f"0x{b_o:02X}" if b_o is not None else "EOF",
                "recon_hex": f"0x{b_r:02X}" if b_r is not None else "EOF",
                "xor_int": xor_int,
                "xor_mask": xor_bin,
                "xor_bin": xor_bin,
                "reason": reason,
            })

    if not orig.is_hex and not recon.is_hex:
        b_orig = orig.raw_bytes or b""
        b_recon = recon.raw_bytes or b""
        len_o, len_r = len(b_orig), len(b_recon)
        min_len = min(len_o, len_r)
        total_bytes = max(len_o, len_r)

        if b_orig != b_recon:
            for offset in range(min_len):
                bo = b_orig[offset]
                br = b_recon[offset]
                if bo != br:
                    record_mismatch(offset, bo, br, "diff")
            for offset in range(min_len, total_bytes):
                bo = b_orig[offset] if offset < len_o else None
                br = b_recon[offset] if offset < len_r else None
                reason = "missing" if br is None else "extra"
                record_mismatch(offset, bo, br, reason)
    else:
        map_o = orig.byte_map if orig.is_hex else dict(enumerate(orig.raw_bytes or b""))
        map_r = recon.byte_map if recon.is_hex else dict(enumerate(recon.raw_bytes or b""))
        assert map_o is not None and map_r is not None

        all_addrs = sorted(map_o.keys() | map_r.keys())
        total_bytes = len(all_addrs)
        if map_o != map_r:
            for addr in all_addrs:
                bo = map_o.get(addr)
                br = map_r.get(addr)
                if bo == br:
                    continue
                if br is None:
                    reason = "missing"
                elif bo is None:
                    reason = "extra"
                else:
                    reason = "diff"
                record_mismatch(addr, bo, br, reason)

    matching_bytes = total_bytes - mismatched_bytes
    total_bits = total_bytes * 8
    matching_bits = total_bits - mismatched_bits

    if total_bytes == 0:
        match_pct_bytes = 100.0
        match_pct_bits = 100.0
    else:
        match_pct_bytes = (matching_bytes / total_bytes) * 100.0
        match_pct_bits = (matching_bits / total_bits) * 100.0

    is_exact = mismatched_bytes == 0
    result: Dict[str, Any] = {
        "is_exact_match": is_exact,
        "total_bytes": total_bytes,
        "matching_bytes": matching_bytes,
        "mismatched_bytes": mismatched_bytes,
        "total_bits": total_bits,
        "matching_bits": matching_bits,
        "match_percent_bytes": match_pct_bytes,
        "match_percent_bits": match_pct_bits,
        "orig_size": orig.total_populated,
        "recon_size": recon.total_populated,
        "sha256_original": hash_orig,
        "sha256_reassembled": hash_recon,
        "mismatches": mismatches,
        "mismatches_truncated": mismatched_bytes > len(mismatches),
    }
    result["report"] = _build_report(result)
    return result


class BinaryVerifier:
    """Инструмент побитовой валидации и сравнения образов прошивок."""

    @classmethod
    def compute_sha256(cls, data_or_path: Union[str, Path, bytes]) -> str:
        """Вычисляет SHA-256 (нижний регистр) файла (потоково) или массива байтов."""
        hasher = hashlib.sha256()
        if isinstance(data_or_path, (str, Path)):
            p = Path(data_or_path)
            if not p.is_file():
                return ""
            with open(p, "rb") as f:
                while chunk := f.read(65536):
                    hasher.update(chunk)
        else:
            hasher.update(data_or_path)
        return hasher.hexdigest()

    @classmethod
    def compare_files(
        cls,
        orig_source: Union[str, Path, bytes],
        recon_source: Union[str, Path, bytes],
        max_mismatches: int = DEFAULT_MAX_MISMATCHES,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_span_bytes: Optional[int] = DEFAULT_MAX_SPAN_BYTES,
        max_populated_bytes: int = DEFAULT_MAX_POPULATED_BYTES,
    ) -> Dict[str, Any]:
        """
        Каноническое побитовое сравнение двух прошивок (.hex/.bin/bytes).
        Возвращает структурированный словарь с метриками и отчётом.
        """
        orig_img = load_firmware_image(
            orig_source,
            max_file_bytes=max_file_bytes,
            max_span_bytes=max_span_bytes,
            max_populated_bytes=max_populated_bytes,
        )
        recon_img = load_firmware_image(
            recon_source,
            max_file_bytes=max_file_bytes,
            max_span_bytes=max_span_bytes,
            max_populated_bytes=max_populated_bytes,
        )
        return _compare_images(orig_img, recon_img, max_mismatches=max_mismatches)

    @classmethod
    def verify_bit_exact(
        cls,
        orig_bin: Union[str, Path, bytes],
        recon_bin: Union[str, Path, bytes],
        max_mismatches: int = DEFAULT_MAX_MISMATCHES,
    ) -> Tuple[bool, List[Dict[str, Any]], str]:
        """
        Упрощённый метод побитовой верификации.
        Возвращает: (is_match, mismatches, diff_report).
        """
        res = cls.compare_files(orig_bin, recon_bin, max_mismatches=max_mismatches)
        return res["is_exact_match"], res["mismatches"], res["report"]

    # Алиасы для совместимости с существующими вызовами
    @classmethod
    def compare_binaries(cls, orig_bin, recon_bin):
        return cls.verify_bit_exact(orig_bin, recon_bin)

    @classmethod
    def verify_files(cls, orig_bin, recon_bin):
        return cls.verify_bit_exact(orig_bin, recon_bin)

    @classmethod
    def verify(cls, orig_bin, recon_bin):
        return cls.verify_bit_exact(orig_bin, recon_bin)
