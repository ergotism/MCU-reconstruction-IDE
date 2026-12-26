"""Select bounded, actually executed AVR BRBS/BRBC PCs inside virtual helpers.

Addresses come from nm symbol ranges of the already proven exact-Flash debug ELF;
instruction words come from the original candidate HEX, not from DWARF line
heuristics. This selects branches for an *independent* same-HEX replay, not
branch outcomes, source costs or cross-firmware equivalence.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path

from intelhex import IntelHex

SYMBOL = re.compile(r'^([0-9a-fA-F]{1,8}) ([0-9a-fA-F]{1,8}) [Tt] fw::(mem_read|mem_write)\(.*\)$')


def select(*, candidate: Path, debug_elf: Path, mapping: dict,
           windows: dict, summary: dict, entries: dict,
           nm: str = 'avr-nm', addr2line: str = 'avr-addr2line') -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
        if (mapping['status'] != 'diagnostic_only' or mapping['debug_flash_identical'] is not True or
                windows['status'] != 'diagnostic_only' or summary['status'] != 'diagnostic_only' or
                entries['status'] != 'diagnostic_only' or
                summary['candidate_pc_coverage_complete'] is not True or
                any(x['candidate_sha256'] != digest for x in (mapping, windows, summary, entries)) or
                len(windows['rows']) != 4 or not debug_elf.is_file()):
            raise ValueError('Exact-Flash identity and full candidate PC coverage required')
        output = subprocess.run([nm, '-S', '-n', '-C', str(debug_elf)], check=True,
                                capture_output=True, text=True, timeout=30).stdout
        if len(output) > 2_000_000:
            raise ValueError('Unbounded AVR symbol table')
        symbols = {}
        for line in output.splitlines():
            found = SYMBOL.fullmatch(line)
            if not found:
                continue
            start, size, name = int(found[1], 16), int(found[2], 16), found[3]
            if (name in symbols or start < 2 or start % 2 or size < 2 or
                    size % 2 or size > 4096 or start + size > 524288):
                raise ValueError('Invalid out-of-line helper symbol bounds')
            symbols[name] = (start, size)
        if set(symbols) != {'mem_read', 'mem_write'}:
            raise ValueError('Missing or ambiguous memory helper symbol ranges')
        for label, (start, size) in symbols.items():
            if any(row['helper_entry_pc_visits'][label]['pc_word'] != start // 2
                   for row in entries['rows']):
                raise ValueError('Helper symbol and attested entry PC differ')
        seen = {pc['pc_word'] for row in windows['rows'][2:] for pc in row['top_pcs']}
        image = IntelHex(str(candidate))
        loaded = set(image.addresses())
        choices = []
        for label, (start, size) in symbols.items():
            selected = 0
            for pc in range(start // 2, (start + size) // 2):
                if pc not in seen:
                    continue
                byte = pc * 2
                if byte not in loaded or byte + 1 not in loaded:
                    raise ValueError('Observed helper PC has no loaded opcode bytes')
                opcode = image[byte] | image[byte + 1] << 8
                if opcode & 0xF800 == 0xF000 and (opcode >> 3) & 0x7f:
                    choices.append({'helper': label, 'pc_word': pc, 'opcode_word': opcode})
                    selected += 1
            if not selected:
                raise ValueError(f'No executed, unambiguous BRxx in {label}')
        choices.sort(key=lambda x: x['pc_word'])
        if not 1 <= len(choices) <= 64 or len({x['pc_word'] for x in choices}) != len(choices):
            raise ValueError('Unbounded or duplicate selected branch PCs')
        lines = subprocess.run([addr2line, '-f', '-C', '-e', str(debug_elf),
                                *(f'0x{2 * x["pc_word"]:x}' for x in choices)],
                               check=True, capture_output=True, text=True, timeout=30).stdout.splitlines()
        if len(lines) != 2 * len(choices):
            raise ValueError('Incomplete bounded debug branch line mapping')
        for choice, function, location in zip(choices, lines[::2], lines[1::2]):
            if (not function.startswith('fw::' + choice['helper'] + '(') or
                    not location.rsplit(':', 1)[-1].isdigit() or
                    not location.split(':', 1)[0].endswith('generated.cpp')):
                raise ValueError('Branch debug line not in exact helper source')
            choice['cpp_line'] = int(location.rsplit(':', 1)[-1])
        result.update(status='diagnostic_only', candidate_sha256=digest,
                      branches=choices, pc_time_branch_words=[x['pc_word'] for x in choices],
                      scope='Executed BRBS/BRBC only, within exact-Flash nm function ranges; '
                            'excludes CPSE/SBRC/SBRS and other control flow. Not taken counts, '
                            'exclusive cost, branch safety or firmware equivalence.')
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def run(root: Path) -> dict:
    base = root / 'uart-command-pc/full'
    result = select(candidate=root / 'current-candidate/candidate.hex',
                    debug_elf=base / 'source/debug.elf',
                    mapping=json.loads((base / 'source/attribution.json').read_text()),
                    windows=json.loads((base / 'pc-windows.json').read_text()),
                    summary=json.loads((base / 'summary.json').read_text()),
                    entries=json.loads((base / 'helper-entry-pcs.json').read_text()))
    (base / 'helper-branch-selection.json').write_text(json.dumps(result, indent=2) + '\n')
    return result
