"""Diagnostic two-instruction AVR block: (E)LPM Z+ immediately followed by ST X+.

No firmware PC, source register, pin or MCU-specific address is hardcoded. The
fast branch is allowed only when hardware interrupts are disabled, the virtual
source is inside one attested generated Flash chunk, and the destination is
virtual data SRAM. Everything else executes the *unchanged* two IR statements.
No product generator path or timing-equivalence claim uses this transform.
"""
from __future__ import annotations

import re


_FLASH = re.compile(
    r"^  if \(\(uint(?P<bits>16|32)_t\)\(a - 0x(?P<start>[0-9A-Fa-f]+)\) < "
    r"0x(?P<size>[0-9A-Fa-f]+)\) return (?P<read>.+);$", re.MULTILINE)
_PAIR = re.compile(
    r"^(?P<indent>  )\{ const uint(?P<bits>16|32)_t p = (?P<z>far_z\(\)|pair\(30\)); "
    r"r\[(?P<reg>\d{1,2})\] = fw_lpm\(p, (?P<flash_at>0x[0-9A-Fa-f]+)\); "
    r"(?P<inc>set_far_z\(p \+ 1\)|set_pair\(30, p \+ 1\))\; \}  // (?P<flash_pc>[0-9A-Fa-f]+): "
    r"(?P<flash_op>elpm|lpm) r(?P<flash_reg>\d{1,2}), Z\+[^\n]*\n"
    r"(?P=indent)\{ const uint16_t p = pair\(26\); mem_write\(p, r\[(?P=reg)\], "
    r"(?P<store_at>0x[0-9A-Fa-f]+)\); set_pair\(26, p \+ 1\); \}  // "
    r"(?P<store_pc>[0-9A-Fa-f]+): st X\+, r(?P<store_reg>\d{1,2})[^\n]*$",
    re.MULTILINE,
)


def _flash_chunks(source: str) -> list[tuple[int, int, str, int]]:
    chunks = []
    for line in _FLASH.finditer(source):
        start, size, bits = int(line['start'], 16), int(line['size'], 16), int(line['bits'])
        name = f'flash_{line["start"]}'
        offset = f'(uint{bits}_t)(a - 0x{line["start"]})'
        expected = (f'pgm_read_byte_far(pgm_get_far_address({name}) + {offset})' if bits == 32
                    else f'pgm_read_byte(&{name}[{offset}])')
        if line['read'] != expected or not 0 < size <= 0x4000 or start + size > 1 << bits:
            raise ValueError('Generated Flash chunk/read layout changed')
        chunks.append((start, size, name, bits))
    if not chunks or any(a + n > b for (a, n, _, _), (b, _, _, _) in zip(chunks, chunks[1:])):
        raise ValueError('Flash chunks missing, overlapping or unsorted')
    # Do not trust a return expression alone: it must reference an actual
    # generated array with exactly the advertised number of initializer bytes.
    for _, size, name, _ in chunks:
        array = re.search(r'(?m)^static const uint8_t ' + re.escape(name) +
                          r'\[\] PROGMEM = \{\n(?P<bytes>(?:  (?:0x[0-9A-Fa-f]{2},? ?)+\n)+)\};$', source)
        if not array or len(re.findall(r'0x[0-9A-Fa-f]{2}\b', array['bytes'])) != size:
            raise ValueError('Flash initializer does not match advertised extent')
    return chunks


def direct_copy_block_source(source: str) -> str:
    chunks = _flash_chunks(source)
    changes = 0

    def replace(match: re.Match[str]) -> str:
        nonlocal changes
        bits, reg = int(match['bits']), int(match['reg'])
        flash_pc, store_pc = int(match['flash_pc'], 16), int(match['store_pc'], 16)
        if (reg >= 32 or reg in (26, 27, 30, 31) or
                reg != int(match['flash_reg']) or reg != int(match['store_reg']) or
                flash_pc + 2 != store_pc or
                flash_pc != int(match['flash_at'], 16) or
                store_pc != int(match['store_at'], 16) or
                (bits, match['z'], match['inc'], match['flash_op']) not in (
                    (32, 'far_z()', 'set_far_z(p + 1)', 'elpm'),
                    (16, 'pair(30)', 'set_pair(30, p + 1)', 'lpm'))):
            raise ValueError('Nonadjacent, aliasing or mismatched copy block: no probe built')
        # A branch into the second instruction would skip the Flash read;
        # never fold a block with a CFG entry there, even if the label is
        # located elsewhere in the generated function text.
        if re.search(r'(?m)^\s*L_' + match['store_pc'].lower() + r':', source, re.IGNORECASE):
            raise ValueError('Second instruction has an external CFG entry')
        available = [chunk for chunk in chunks if chunk[3] == bits]
        if not available or len(available) != len(chunks):
            raise ValueError('Mixed or missing generated Flash chunks')
        original = match.group()
        # Exact original statements are kept as the fallback. Never turn
        # an interrupt-enabled memory operation into an atomic copy block.
        indent = match['indent']
        branches = []
        for start, size, name, _ in available:
            delta = f'(uint{bits}_t)(block_z - 0x{start:04X})'
            read = (f'pgm_read_byte_far(pgm_get_far_address({name}) + {delta})' if bits == 32
                    else f'pgm_read_byte(&{name}[{delta}])')
            branches.append((f'!(SREG & 0x80) && block_x >= kRamStart && '
                             f'(uint16_t)(block_x - kRamStart) < kDataSize && '
                             f'{delta} < 0x{size:04X}', read))
        # Repeating the guarded branch for disjoint chunks preserves lookup
        # order; no source bytes, peripheral writes or virtual flags are moved.
        lines = [f'{indent}{{ const uint{bits}_t block_z = {match["z"]}; '
                 f'const uint16_t block_x = pair(26);  // guarded IR copy block']
        for index, (guard, read) in enumerate(branches):
            lines.extend([
                f'{indent}  {"if" if index == 0 else "else if"} ({guard}) {{',
                f'{indent}    r[{reg}] = {read};',
                f'{indent}    set_far_z(block_z + 1);' if bits == 32 else
                f'{indent}    set_pair(30, block_z + 1);',
                f'{indent}    g_data[block_x - kRamStart] = r[{reg}];',
                f'{indent}    set_pair(26, block_x + 1);',
                f'{indent}  }}',
            ])
        lines.append(f'{indent}  else {{')
        lines.extend(indent + '    ' + line.lstrip() for line in original.splitlines())
        lines += [f'{indent}  }}', f'{indent}}}']
        changes += 1
        return '\n'.join(lines)

    transformed = _PAIR.sub(replace, source)
    if not changes:
        raise ValueError('No exact adjacent (E)LPM Z+ / ST X+ block found')
    return transformed
