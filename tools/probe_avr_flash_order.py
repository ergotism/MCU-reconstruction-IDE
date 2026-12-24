"""Optional isolated AVR Flash lookup-order experiment, not an optimization claim.

Reorder only the disjoint range guards of generated fw_lpm; never reorder data
arrays, change trap behavior, or replace the tested firmware in place.
"""
from __future__ import annotations

import re


_BRANCH = re.compile(
    r"^  if \(\(uint(16|32)_t\)\(a - 0x([0-9A-Fa-f]+)\) < 0x([0-9A-Fa-f]+)\) "
    r"return (?:pgm_read_byte_far|pgm_read_byte)\(.+\);$")
_FUNCTION = re.compile(r"FW_NOINLINE uint8_t fw_lpm\(uint(16|32)_t a, uint\1_t at\) \{\n"
                       r"(?P<body>(?:  if .*\n)+)  trap\(at\);\n\}")


def reordered_flash_source(source: str) -> str:
    matches = list(_FUNCTION.finditer(source))
    if len(matches) != 1:
        raise ValueError("Expected one unchanged generated fw_lpm with direct range branches")
    match = matches[0]
    branches = match.group('body').splitlines(keepends=True)
    if len(branches) < 2:
        raise ValueError("Need at least two disjoint Flash chunks to probe lookup order")
    ranges = []
    for line in branches:
        branch = _BRANCH.fullmatch(line.rstrip('\n'))
        if not branch or branch.group(1) != match.group(1):
            raise ValueError("Unexpected Flash range or bit width; no experiment built")
        start, length = int(branch.group(2), 16), int(branch.group(3), 16)
        if not 0 < length <= 0x4000 or start + length > 1 << int(match.group(1)):
            raise ValueError("Out-of-bounds Flash chunk")
        ranges.append((start, start + length))
    if any(left[1] > right[0] for left, right in zip(ranges, ranges[1:])):
        raise ValueError("Flash guards overlap or are unsorted; cannot reorder")
    return source[:match.start('body')] + ''.join(reversed(branches)) + source[match.end('body'):]
