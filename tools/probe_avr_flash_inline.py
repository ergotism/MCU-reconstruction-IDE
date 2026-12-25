"""Isolated timing probe: let the compiler inline only the generated fw_lpm.

The Flash chunks, range checks, reads and trap stay byte-for-byte unchanged.
An inlined read may affect AVR code size, IRQ scheduling and timing, so this
is never an equivalence claim or a product generator setting.
"""
from __future__ import annotations

import re


_FUNCTION = re.compile(
    r"(?P<qual>FW_NOINLINE) uint8_t fw_lpm\(uint(?P<bits>16|32)_t a, "
    r"uint(?P=bits)_t at\) \{\n(?P<body>(?:  if .*\n)+)  trap\(at\);\n\}")
_BRANCH = re.compile(
    r"  if \(\(uint(?P<bits>16|32)_t\)\(a - 0x[0-9A-Fa-f]+\) < "
    r"0x[0-9A-Fa-f]+\) return pgm_read_byte(?:_far)?\(.+\);\n")


def inline_flash_read_source(source: str) -> str:
    matches = list(_FUNCTION.finditer(source))
    if len(matches) != 1:
        raise ValueError('Expected exactly one unmodified generated fw_lpm')
    match = matches[0]
    branches = list(_BRANCH.finditer(match['body']))
    if (not branches or ''.join(branch.group() for branch in branches) != match['body'] or
            any(branch['bits'] != match['bits'] for branch in branches)):
        raise ValueError('Flash lookup body is not the expected range/read/trap layout')
    # A single-token substitution, not an optimized Flash lookup or a new
    # reading convention: the AVR compiler decides whether it can inline it.
    return source[:match.start('qual')] + 'FW_INLINE' + source[match.end('qual'):]
