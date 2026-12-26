"""Fail-closed source-level audit of statically addressed AVR peripheral accesses.

One AVR direct I/O instruction must remain one volatile SFR expression at its
own IR PC. This cannot prove dynamic pointer aliases, machine-cycle timing,
interrupt latency, or the physical peripheral's behavior.
"""
from __future__ import annotations

import re

from core.analysis.dataflow import parse_imm

_PC_LINE = re.compile(r"// ([0-9A-F]{4,6}): (in|out|lds|sts|sbis|sbic|sbi|cbi)\b")
_SFR = re.compile(r"_SFR_(IO8|MEM8)\(0x([0-9A-Fa-f]+)\)")
_DIRECT = {'in', 'out', 'lds', 'sts', 'sbis', 'sbic', 'sbi', 'cbi'}


def audit_direct_io_accesses(program, source: str, ram_start: int) -> tuple[str, ...]:
    """Return discrepancies; an empty tuple attests only the emitted source layout."""
    errors = []
    # One IR PC can occur in more than one emitted function when a function
    # entry overlaps another reachable body. Audit each copy independently.
    sites: dict[int, list[list[tuple[str, int]]]] = {}
    for line in source.splitlines():
        match = _PC_LINE.search(line)
        if match:
            pc = int(match[1], 16)
            sites.setdefault(pc, []).append([(space, int(address, 16))
                                              for space, address in _SFR.findall(line.split('//', 1)[0])])
    for pc, record in program.records.items():
        mnemonic = record['mnemonic']
        if mnemonic not in _DIRECT or not record['operands']:
            continue
        operands = record['operands']
        address = parse_imm(operands[1] if mnemonic in {'in', 'lds'} else operands[0])
        if address is None:
            errors.append(f'0x{pc:04X}: direct I/O operand unresolved')
            continue
        if mnemonic in {'in', 'out', 'sbis', 'sbic', 'sbi', 'cbi'}:
            data_address = address + 0x20
        else:
            data_address = address
        if not 0x20 <= data_address < ram_start or data_address in {0x5D, 0x5E, 0x5F, 0x5B, 0x5C}:
            # SP, SREG, RAMPZ and EIND are virtualized; SRAM is not an SFR.
            continue
        space = 'IO8' if mnemonic in {'sbis', 'sbic', 'sbi', 'cbi'} or (
            mnemonic in {'in', 'out'} and address < 0x3D) else 'MEM8'
        expected = [(space, address if space == 'IO8' else data_address)]
        copies = sites.get(pc, [])
        if not copies or any(actual != expected for actual in copies):
            errors.append(f'0x{pc:04X}: expected one {expected} per emitted copy, found {copies[:4]}')
    return tuple(errors)
