"""Isolated experiment: omit hardware SREG capture on provably dead binary ALU flags.

Only selected generated FW_BINARY call sites with an exact 0x00 live mask
change. Real AVR ALU operation remains inline asm; virtual sr is unchanged.
This is NOT a default optimization and needs independent firmware I/O checks.
"""
from __future__ import annotations

import re

_BINARY = {'add': 'add', 'sub': 'sub', 'and': 'and', 'or': 'or', 'eor': 'eor'}
_SITE = re.compile(r'\bdo_(add|sub|and|or|eor)\((r\[\d+\]), (r\[\d+\]), 0x00\)')


def omit_dead_sreg_capture(source: str) -> str:
    if source.count('namespace fw {') != 1 or 'FW_BINARY(do_add, "add")' not in source:
        raise ValueError('Expected one unmodified generated IR ALU runtime')
    for name, opcode in _BINARY.items():
        marker = f'FW_BINARY(do_{name}, "{opcode}")'
        if source.count(marker) != 1 or f'do_{name}_nf(' in source:
            raise ValueError(f'Expected exactly one original {name} helper')
    replacement_count = 0

    def site(match: re.Match[str]) -> str:
        nonlocal replacement_count
        replacement_count += 1
        name, a, b = match.groups()
        if int(a[2:-1]) >= 32 or int(b[2:-1]) >= 32:
            raise ValueError('Invalid AVR register in no-flags site')
        return f'do_{name}_nf({a}, {b})'

    changed = _SITE.sub(site, source)
    if not replacement_count:
        raise ValueError('No selected, statically dead binary flag sites in source')
    for name, opcode in _BINARY.items():
        marker = f'FW_BINARY(do_{name}, "{opcode}")'
        extra = (f'\nFW_INLINE uint8_t do_{name}_nf(uint8_t a, uint8_t b) {{\n'
                 f'  __asm__ volatile("{opcode} %0, %1" : "+r"(a) : "r"(b));\n'
                 '  return a;\n}\n')
        changed = changed.replace(marker, marker + extra, 1)
    return changed
