"""Isolated probe: inline only the data-SRAM case of post-increment AVR stores.

No firmware address, pin, source register or MCU is specialized. A non-SRAM
store still calls the unchanged mem_write, including I/O, virtual registers,
stack and trap. This is a timing hypothesis, not an equivalence claim.
"""
from __future__ import annotations

import re


_STORE = re.compile(
    r"^(?P<indent>  )\{ const uint16_t p = pair\((?P<low>26|28|30)\); "
    r"mem_write\(p, r\[(?P<reg>\d{1,2})\], (?P<at>0x[0-9A-Fa-f]+)\); "
    r"set_pair\((?P=low), p \+ 1\); \}  // (?P<comment>[0-9A-Fa-f]+): "
    r"st (?P<ptr>[XYZ])\+, r(?P<operand>\d{1,2})(?P<suffix>[^\n]*)$",
    re.MULTILINE,
)


def inline_postincrement_data_store(source: str) -> str:
    """Transform only exact emitter `st pointer+, register` lines; fail closed."""
    count = 0

    def replace(match: re.Match[str]) -> str:
        nonlocal count
        low, reg = int(match['low']), int(match['reg'])
        if (reg >= 32 or match['operand'] != match['reg'] or
                {26: 'X', 28: 'Y', 30: 'Z'}[low] != match['ptr'] or
                int(match['at'], 16) != int(match['comment'], 16)):
            raise ValueError('Post-increment store annotation or register does not match IR')
        count += 1
        return (f"{match['indent']}{{ const uint16_t p = pair({low}); "
                f"if (p >= kRamStart && (uint16_t)(p - kRamStart) < kDataSize) "
                f"g_data[p - kRamStart] = r[{reg}]; "
                f"else mem_write(p, r[{reg}], {match['at']}); "
                f"set_pair({low}, p + 1); }}  // {match['comment']}: "
                f"st {match['ptr']}+, r{reg}{match['suffix']}")

    result = _STORE.sub(replace, source)
    if not count:
        raise ValueError('No exact annotated post-increment st found; no copy-store probe built')
    return result
