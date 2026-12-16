"""
Модуль побитовой верификации (Bit-Exact Verification #1).
Сравнивает исходный бинарный образ прошивки и результат обратной сборки ASM листинга.
Вычисляет канонические SHA-256 хеши и формирует подробный побайтовый/побитовый отчет (Diff).
"""

import sys
import hashlib
from pathlib import Path
from typing import Tuple, List, Dict, Any, Union

_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent


class BinaryVerifier:
    """Инструмент побитовой валидации и сравнения бинарных образов прошивок."""

    @classmethod
    def compute_sha256(cls, data_or_path: Union[str, Path, bytes]) -> str:
        """Вычисляет SHA-256 хеш файла или массива байтов."""
        if isinstance(data_or_path, (str, Path)):
            p = Path(data_or_path)
            if not p.is_file():
                return ""
            raw = p.read_bytes()
        else:
            raw = data_or_path

        hasher = hashlib.sha256()
        hasher.update(raw)
        return hasher.hexdigest().upper()

    @classmethod
    def verify_bit_exact(
        cls,
        orig_bin: Union[str, Path, bytes],
        recon_bin: Union[str, Path, bytes]
    ) -> Tuple[bool, List[Dict[str, Any]], str]:
        """
        Главный метод побитовой верификации.
        Возвращает: (is_match: bool, mismatches: list, diff_report: str)
        """
        # Чтение байтов
        b_orig = Path(orig_bin).read_bytes() if isinstance(orig_bin, (str, Path)) else orig_bin
        b_recon = Path(recon_bin).read_bytes() if isinstance(recon_bin, (str, Path)) else recon_bin

        hash_orig = cls.compute_sha256(b_orig)
        hash_recon = cls.compute_sha256(b_recon)

        len_orig = len(b_orig)
        len_recon = len(b_recon)

        if b_orig == b_recon:
            report = (
                "============================================================\n"
                "  BIT-EXACT VERIFICATION #1: 100% MATCH SUCCESSFUL\n"
                "============================================================\n"
                f"  Binary Size: {len_orig} bytes\n"
                f"  Original SHA-256:     {hash_orig}\n"
                f"  Reconstructed SHA-256:{hash_recon}\n"
                "  Discrepancies: 0 bytes (0.00%)\n"
                "  Status: PASS (Bit-for-bit identical)\n"
                "============================================================"
            )
            return True, [], report

        # Поиск несовпадений
        mismatches: List[Dict[str, Any]] = []
        max_len = max(len_orig, len_recon)
        min_len = min(len_orig, len_recon)

        for offset in range(min_len):
            byte_o = b_orig[offset]
            byte_r = b_recon[offset]
            if byte_o != byte_r:
                xor_diff = byte_o ^ byte_r
                mismatches.append({
                    "offset": offset,
                    "orig_byte": byte_o,
                    "recon_byte": byte_r,
                    "xor_mask": xor_diff,
                    "orig_hex": f"0x{byte_o:02X}",
                    "recon_hex": f"0x{byte_r:02X}",
                    "xor_bin": f"{xor_diff:08b}"
                })

        # Дополнительные байты при разной длине
        if len_orig != len_recon:
            for offset in range(min_len, max_len):
                byte_o = b_orig[offset] if offset < len_orig else None
                byte_r = b_recon[offset] if offset < len_recon else None
                mismatches.append({
                    "offset": offset,
                    "orig_byte": byte_o,
                    "recon_byte": byte_r,
                    "orig_hex": f"0x{byte_o:02X}" if byte_o is not None else "EOF",
                    "recon_hex": f"0x{byte_r:02X}" if byte_r is not None else "EOF",
                    "xor_mask": 0xFF,
                    "xor_bin": "11111111"
                })

        # Формирование отчета об ошибке
        diff_lines = [
            "============================================================",
            "  BIT-EXACT VERIFICATION #1: MISMATCH DETECTED",
            "============================================================",
            f"  Original Size:      {len_orig} bytes | SHA-256: {hash_orig}",
            f"  Reconstructed Size: {len_recon} bytes | SHA-256: {hash_recon}",
            f"  Total Mismatched Bytes: {len(mismatches)} / {max_len}",
            "------------------------------------------------------------",
            "  Offset      Original    Rebuilt     XOR Mask (Bit Diff)",
            "------------------------------------------------------------"
        ]

        # Выводим до 20 первых несовпадений
        for m in mismatches[:20]:
            diff_lines.append(
                f"  0x{m['offset']:06X}    {m['orig_hex']:<10}  {m['recon_hex']:<10}  {m.get('xor_bin', ''):<10}"
            )

        if len(mismatches) > 20:
            diff_lines.append(f"  ... и еще {len(mismatches) - 20} несовпадающих байт.")

        diff_lines.append("============================================================")

        return False, mismatches, "\n".join(diff_lines)

    # Алиасы методов для совместимости со всеми модулями
    @classmethod
    def compare_binaries(cls, orig_bin, recon_bin):
        return cls.verify_bit_exact(orig_bin, recon_bin)

    @classmethod
    def verify_files(cls, orig_bin, recon_bin):
        return cls.verify_bit_exact(orig_bin, recon_bin)

    @classmethod
    def verify(cls, orig_bin, recon_bin):
        return cls.verify_bit_exact(orig_bin, recon_bin)