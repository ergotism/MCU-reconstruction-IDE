"""Conservative IR-CFG-to-C++ do/while reconstruction for linear copy loops.

Only restructures control flow: emitted instruction statements, memory order,
flags and loop_sync are kept verbatim. No time equivalence is promised. The
loop must have one backedge and one exit; a single direct preheader entry at
the comparison may skip the first copy. Other interior entries are refused.
An eligible IR loop with mismatched emitted source fails closed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from core.analysis.dataflow import parse_reg
from core.analysis.ir_program import IRProgram, record_target, successor_addresses


@dataclass(frozen=True)
class StructuredLoops:
    code: str
    addresses: tuple[int, ...]

    @property
    def count(self) -> int:
        return len(self.addresses)


def _eligible(program: IRProgram, function, branch: int) -> tuple[tuple[int, ...], bool] | None:
    records = program.records
    rec = records[branch]
    start = record_target(rec)
    if rec['mnemonic'] != 'brne' or start is None or start >= branch:
        return None
    by_address = [a for a in function.addresses if start <= a <= branch]
    if not by_address or by_address[0] != start or by_address[-1] != branch:
        return None
    names = [records[a]['mnemonic'] for a in by_address]
    if names not in (['st', 'cpi', 'cpc', 'brne'],
                     ['lpm', 'st', 'cpi', 'cpc', 'brne'],
                     ['elpm', 'st', 'cpi', 'cpc', 'brne']):
        return None
    if any(records[a]['size_bytes'] != 2 or b != a + 2
           for a, b in zip(by_address, by_address[1:])):
        return None
    st, cpi, cpc = (records[a] for a in by_address[-4:-1])
    if (len(st['operands']) != 2 or st['operands'][0].upper() != 'X+' or
            len(cpi['operands']) != 2 or parse_reg(cpi['operands'][0]) != 26 or
            len(cpc['operands']) != 2 or parse_reg(cpc['operands'][0]) != 27):
        return None
    src = parse_reg(st['operands'][1])
    cmp_reg = parse_reg(cpc['operands'][1])
    if src is None or cmp_reg is None or src in (26, 27, 30, 31) or cmp_reg in (26, 27, 30, 31, src):
        return None
    if len(by_address) == 5:
        load = records[start]
        if (len(load['operands']) != 2 or parse_reg(load['operands'][0]) != src or
                load['operands'][1].upper() != 'Z+'):
            return None
    # An ISR may interleave at the same C++ statement boundaries as before;
    # no instruction is combined or moved across the branch/sync barrier.
    interior = set(by_address[1:])
    if function.entry in interior:
        return None
    compare = by_address[-3]
    external = []
    for addr in function.addresses:
        successors = successor_addresses(addr, records, program.flash, function.indirect)
        if addr in by_address[:-1]:
            if successors != [addr + 2]:
                return None
        elif addr == branch:
            if len(successors) != 2 or set(successors) != {start, branch + 2}:
                return None
        else:
            external.extend((addr, target) for target in successors if target in interior)
    # A preheader may skip the initial copy and enter only at the comparison.
    # This is common in compiler-generated Flash/.bss initialization. Keep its
    # original goto into the while body; never synthesize a speculative copy.
    precheck = bool(external)
    if precheck and (external != [(start - 2, compare)] or
                     records[start - 2]['mnemonic'] != 'rjmp' or
                     record_target(records[start - 2]) != compare):
        return None
    return tuple(by_address), precheck


def describe_copy_loop_candidates(program: IRProgram) -> list[dict]:
    """Bounded CFG evidence for refusals, never an optimization decision."""
    found = []
    for function in program.functions.values():
        addresses = function.addresses
        for branch in addresses:
            rec = program.records[branch]
            start = record_target(rec)
            if rec['mnemonic'] != 'brne' or start is None or start >= branch:
                continue
            body = [a for a in addresses if start <= a <= branch]
            names = [program.records[a]['mnemonic'] for a in body]
            if not ({'st', 'cpi', 'cpc'} <= set(names) and len(body) <= 12):
                continue
            interior = set(body[1:])
            external = [(a, target) for a in addresses if a not in body
                        for target in successor_addresses(a, program.records, program.flash, function.indirect)
                        if target in interior]
            found.append({'entry': f'0x{start:04X}', 'branch': f'0x{branch:04X}',
                          'mnemonics': names, 'external_entries': [
                              [f'0x{a:04X}', f'0x{target:04X}'] for a, target in external[:8]],
                          'eligible': _eligible(program, function, branch) is not None})
            if len(found) == 10:
                return found
    return found


def structure_copy_loops(program: IRProgram, source: str) -> StructuredLoops:
    lines = source.splitlines()
    transformed = []
    for function in program.functions.values():
        for branch in function.addresses:
            eligible = _eligible(program, function, branch)
            if not eligible:
                continue
            block, precheck = eligible
            label = f'L_{block[0]:04X}:'
            positions = [i for i, line in enumerate(lines) if line == label]
            if len(positions) != 1:
                raise ValueError(f'IR loop 0x{block[0]:04X}: missing or ambiguous entry label')
            start = positions[0]
            # Scan through a possible comparison label, but never into the
            # next instruction after the branch. Every line is then checked.
            expected = list(block)
            segment = lines[start + 1:]
            annotated = []
            for index, line in enumerate(segment):
                match = re.search(r'// ([0-9A-F]{4,6}):\s', line)
                if match:
                    annotated.append((index, int(match.group(1), 16)))
                    if len(annotated) == len(block):
                        break
            if [a for _, a in annotated] != expected:
                raise ValueError(f'IR loop 0x{block[0]:04X}: emitted instruction order changed')
            last = annotated[-1][0]
            segment = segment[:last + 1]
            branch_line = segment[last]
            if (not re.fullmatch(r'  if \(!\(sr & 0x02\)\) goto L_' + f'{block[0]:04X}' +
                                     r';  // ' + f'{branch:04X}' + r': brne .+', branch_line) or
                    segment.count('  loop_sync();') != 1 or segment[last - 1] != '  loop_sync();'):
                raise ValueError(f'IR loop 0x{block[0]:04X}: extra CFG/flags/memory operation')
            allowed_labels = {f'L_{block[-3]:04X}:'} if precheck else set()
            annotated_indices = {i for i, _ in annotated}
            if any(line != '  loop_sync();' and line not in allowed_labels
                   for index, line in enumerate(segment[:last]) if index not in annotated_indices):
                raise ValueError(f'IR loop 0x{block[0]:04X}: extra CFG/flags/memory operation')
            if precheck and segment.count(f'L_{block[-3]:04X}:') != 1:
                raise ValueError(f'IR loop 0x{block[0]:04X}: missing comparison label')
            if precheck:
                preheader = (f'  goto L_{block[-3]:04X};  // '
                             f'{block[0] - 2:04X}: rjmp ')
                if sum(line.startswith(preheader) for line in lines) != 1:
                    raise ValueError(f'IR loop 0x{block[0]:04X}: preheader source changed')
                # A direct goto from the original preheader may enter at the
                # comparison label. No declarations are crossed (instruction
                # temporaries are in their own scopes). No copy is synthesized.
                lines.insert(start + 1, f'  while (true) {{  // structured IR copy loop with precheck 0x{block[0]:04X}..0x{branch:04X}')
                lines[start + 2 + last:start + 3 + last] = [
                    '  if (sr & 0x02) break;  // ' + branch_line.split('  // ', 1)[1],
                    '  }']
            else:
                lines.insert(start + 1, f'  do {{  // structured IR copy loop 0x{block[0]:04X}..0x{branch:04X}')
                lines[start + 2 + last] = ('  } while (!(sr & 0x02));  // ' +
                                          branch_line.split('  // ', 1)[1])
            transformed.append(block[0])
    return StructuredLoops('\n'.join(lines) + '\n', tuple(transformed))
