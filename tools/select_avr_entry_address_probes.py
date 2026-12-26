"""Select exact-Flash virtual-memory helper entry PCs and explicit data bins.

AVR-GCC's 16-bit first argument uses r25:r24. The runner reads those bytes
before the function's first instruction; a separate compiled fixture must
exercise this ABI interpretation. No raw firmware or Arduino address semantics
are inferred from the numeric PC alone.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

CONSTANTS = ('kRamStart', 'kDataSize', 'kStackBase', 'kStackSize')


def select(*, source: Path, mapping: dict, entries: dict) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        text = source.read_text(encoding='utf-8')
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        if (mapping['status'] != 'diagnostic_only' or
                mapping['debug_flash_identical'] is not True or
                mapping['source_sha256'] != digest or
                mapping['candidate_sha256'] != entries['candidate_sha256'] or
                entries['status'] != 'diagnostic_only' or len(entries['rows']) != 2):
            raise ValueError('Exact source/Flash and attested helper entries required')
        values = {}
        for name in CONSTANTS:
            matches = re.findall(r'^constexpr uint16_t ' + name + r' = 0x([0-9A-Fa-f]{1,4});$',
                                 text, re.MULTILINE)
            if len(matches) != 1:
                raise ValueError('Expected one exact generated virtual-memory bound: ' + name)
            values[name] = int(matches[0], 16)
        start = values['kRamStart']
        data_end = start + values['kDataSize']
        stack = values['kStackBase']
        end = stack + values['kStackSize']
        if not 0x20 <= start < data_end <= stack < end <= 65536:
            raise ValueError('Virtual data/stack bounds overlap or exceed AVR data address space')
        probes = []
        for name, signature in (('mem_read', 'uint8_t mem_read(uint16_t a, uint16_t at)'),
                                ('mem_write', 'void mem_write(uint16_t a, uint8_t v, uint16_t at)')):
            if text.count('FW_NOINLINE ' + signature + ' {') != 1:
                raise ValueError('Unexpected AVR-GCC helper signature for r25:r24 ABI probe')
            pc = entries['rows'][0]['helper_entry_pc_visits'][name]['pc_word']
            if (type(pc) is not int or not 0 <= pc < 262144 or
                    any(row['helper_entry_pc_visits'][name]['pc_word'] != pc
                        for row in entries['rows'])):
                raise ValueError('Helper entry PC differs across selected windows')
            probes.append({'pc_word': pc, 'ram_start': start,
                           'data_end': data_end, 'stack_start': stack, 'stack_end': end})
        if probes[0]['pc_word'] == probes[1]['pc_word']:
            raise ValueError('Read/write helpers alias one entry PC')
        result.update(status='diagnostic_only', candidate_sha256=entries['candidate_sha256'],
                      source_sha256=digest,
                      probes={'mem_read': probes[0], 'mem_write': probes[1]},
                      pc_entry_address_probes=probes,
                      regions=['register', 'io_or_virtual_control', 'virtual_data',
                               'unmapped_gap', 'virtual_stack', 'out_of_virtual_memory'],
                      scope='ABI first uint16_t argument r25:r24 at exact-Flash noinline entry PC; '
                            'partition by exact generated memory bounds. Requires independent ABI '
                            'positive control; classification of *observed argument* only, '
                            'not nested helper cost or equivalence.')
    except (KeyError, TypeError, ValueError, OSError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def run(root: Path) -> dict:
    base = root / 'uart-command-pc/full'
    result = select(source=root / 'current-candidate/generated.cpp',
                    mapping=json.loads((base / 'source/attribution.json').read_text()),
                    entries=json.loads((base / 'helper-entry-pcs.json').read_text()))
    (base / 'helper-entry-address-selection.json').write_text(json.dumps(result, indent=2) + '\n')
    return result
