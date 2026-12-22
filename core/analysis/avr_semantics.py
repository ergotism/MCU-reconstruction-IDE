"""Small, explicit AVR ALU reference semantics for differential tests.

This module models selected arithmetic/logical instructions only. It is not an
AVR emulator, timing model, peripheral model, or firmware translator.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, FrozenSet


@dataclass(frozen=True)
class ALUResult:
    value: int
    width: int
    flags: Dict[str, int]
    flags_written: FrozenSet[str]
    writes_destination: bool = True


def execute_alu(
    mnemonic: str,
    rd: int,
    rr: int = 0,
    *,
    carry_in: int = 0,
    old_z: int = 1,
    width: int = 8,
) -> ALUResult:
    """Execute a supported AVR ALU operation, returning only flags it modifies.

    For 8-bit operations `rd` and `rr` are byte values. For ADIW/SBIW, `rd`
    is a 16-bit pair value and `rr` is the immediate. `old_z` is used by the
    AVR chained-zero rule for ADC/SBC/CPC/SBCI.
    """
    op = (mnemonic or "").strip().lower()
    if carry_in not in (0, 1) or old_z not in (0, 1):
        raise ValueError("carry_in and old_z must be zero or one")
    if op in {"adiw", "sbiw"}:
        if width != 16 or not (0 <= rd <= 0xFFFF) or not (0 <= rr <= 0x3F):
            raise ValueError("ADIW/SBIW require a 16-bit pair, six-bit immediate, and width=16")
        result = (rd + rr) & 0xFFFF if op == "adiw" else (rd - rr) & 0xFFFF
        old15, new15 = (rd >> 15) & 1, (result >> 15) & 1
        negative = new15
        if op == "adiw":
            overflow = (1 - old15) & new15
            carry = old15 & (1 - new15)
        else:
            overflow = old15 & (1 - new15)
            carry = new15 & (1 - old15)
        flags = {
            "Z": int(result == 0), "N": negative, "V": overflow,
            "S": negative ^ overflow, "C": carry,
        }
        return ALUResult(result, 16, flags, frozenset(flags))

    if width != 8 or not (0 <= rd <= 0xFF) or not (0 <= rr <= 0xFF):
        raise ValueError("8-bit ALU operations require byte operands and width=8")
    mask = 0xFF
    result: int
    flags: Dict[str, int]
    writes_destination = op not in {"cp", "cpc", "cpi", "tst"}

    if op in {"add", "adc", "sub", "sbc", "cp", "cpc", "cpi", "subi", "sbci"}:
        subtract = op in {"sub", "sbc", "cp", "cpc", "cpi", "subi", "sbci"}
        chained = op in {"adc", "sbc", "cpc", "sbci"}
        cin = carry_in if chained else 0
        wide = rd - rr - cin if subtract else rd + rr + cin
        result = wide & mask
        d7, r7, q7 = (rd >> 7) & 1, (rr >> 7) & 1, (result >> 7) & 1
        if subtract:
            overflow = (d7 & (1 - r7) & (1 - q7)) | ((1 - d7) & r7 & q7)
            half = (((1 - ((rd >> 3) & 1)) & ((rr >> 3) & 1)) |
                    (((rr >> 3) & 1) & ((result >> 3) & 1)) |
                    (((result >> 3) & 1) & (1 - ((rd >> 3) & 1))))
            carry = int(rd < rr + cin)
        else:
            overflow = ((1 - d7) & (1 - r7) & q7) | (d7 & r7 & (1 - q7))
            half = int(((rd & 0x0F) + (rr & 0x0F) + cin) > 0x0F)
            carry = int(wide > 0xFF)
        negative = q7
        zero = int(result == 0 and (old_z if chained else 1))
        flags = {
            "H": half, "S": negative ^ overflow, "V": overflow,
            "N": negative, "Z": zero, "C": carry,
        }
    elif op in {"and", "andi", "or", "ori", "eor", "tst"}:
        if op == "tst":
            result = rd
        elif op in {"and", "andi"}:
            result = rd & rr
        elif op in {"or", "ori"}:
            result = rd | rr
        else:
            result = rd ^ rr
        result &= mask
        negative = (result >> 7) & 1
        overflow = 0
        flags = {"S": negative, "V": overflow, "N": negative, "Z": int(result == 0)}
        writes_destination = op != "tst"
    elif op == "com":
        result = (~rd) & mask
        negative = (result >> 7) & 1
        overflow = 0
        flags = {"S": negative, "V": overflow, "N": negative, "Z": int(result == 0), "C": 1}
    elif op in {"inc", "dec"}:
        result = (rd + 1) & mask if op == "inc" else (rd - 1) & mask
        negative = (result >> 7) & 1
        overflow = int(result == (0x80 if op == "inc" else 0x7F))
        flags = {"S": negative ^ overflow, "V": overflow, "N": negative, "Z": int(result == 0)}
    else:
        raise NotImplementedError(f"AVR ALU semantics not implemented for {mnemonic!r}")
    return ALUResult(result, 8, flags, frozenset(flags), writes_destination)
