"""Count observed helper *entry-instruction PCs* in attested UART-to-TX windows.

Requires a separately built, already verified identical-Flash debug ELF and a
complete PC histogram. Execution of a symbol's first instruction is NOT an
exclusive function cost or proof of the number of logical IR operations.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

HELPERS = ('push8', 'pop8', 'mem_read', 'mem_write')
SYMBOL = re.compile(r'^([0-9a-fA-F]{1,8}) [Tt] fw::(push8|pop8|mem_read|mem_write)\(.*\)$')


def count_entries(*, debug_elf: Path, mapping: dict, windows: dict,
                  summary: dict, nm: str = 'avr-nm') -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        if (mapping['status'] != 'diagnostic_only' or
                mapping['debug_flash_identical'] is not True or
                windows['status'] != 'diagnostic_only' or
                summary['status'] != 'diagnostic_only' or
                summary['candidate_pc_coverage_complete'] is not True or
                not debug_elf.is_file() or
                len(windows['rows']) != 4 or len(summary['rows']) != 4 or
                mapping['candidate_sha256'] != windows['candidate_sha256'] or
                summary['candidate_sha256'] != windows['candidate_sha256']):
            raise ValueError('Exact-Flash mapping or complete selected windows unavailable')
        output = subprocess.run([nm, '-n', '-C', str(debug_elf)], check=True,
                                capture_output=True, text=True, timeout=30).stdout
        if len(output) > 2_000_000:
            raise ValueError('Unbounded debug ELF symbol table')
        symbols: dict[str, int] = {}
        for line in output.splitlines():
            found = SYMBOL.fullmatch(line)
            if not found:
                continue
            address, name = int(found[1], 16), found[2]
            if name in symbols or address < 2 or address % 2 or address >= 524288:
                raise ValueError('Duplicate, unaligned or out-of-Flash helper symbol')
            symbols[name] = address // 2
        if set(symbols) != set(HELPERS) or len(set(symbols.values())) != len(HELPERS):
            raise ValueError('Missing or aliased out-of-line virtual helper symbols')
        rows = []
        for raw, checked in zip(windows['rows'], summary['rows']):
            if raw['firmware'] != checked['firmware'] or raw['command'] != checked['command'] or \
                    raw['total_steps'] != checked['total_steps'] or \
                    raw['total_scheduled_cycles'] != checked['total_scheduled_cycles'] or \
                    raw['other_steps'] != 0 or raw['other_scheduled_cycles'] != 0:
                raise ValueError('PC profile and audited full coverage differ')
            if raw['firmware'] != 'reconstructed':
                continue
            by_pc = {p['pc_word']: (p['steps'], c) for p, c in zip(
                raw['top_pcs'], raw['top_pc_scheduled_cycles'])}
            if len(by_pc) != len(raw['top_pcs']):
                raise ValueError('Duplicated observed PC')
            visits = {}
            for name, pc in symbols.items():
                if pc not in by_pc or by_pc[pc][0] <= 0:
                    raise ValueError('Helper symbol entry was not an observed PC')
                visits[name] = {'pc_word': pc, 'entry_pc_steps': by_pc[pc][0],
                                'entry_pc_scheduled_cycles': by_pc[pc][1]}
            rows.append({'command': checked['command'], 'total_steps': checked['total_steps'],
                         'total_scheduled_cycles': checked['total_scheduled_cycles'],
                         'helper_entry_pc_visits': visits})
        if len(rows) != 2:
            raise ValueError('Expected two selected candidate command windows')
        result.update(status='diagnostic_only', candidate_sha256=windows['candidate_sha256'],
                      rows=rows, scope='Symbol first-instruction PC executions in two complete same-HEX '
                          'UART-to-output histograms, nm symbols from exact-Flash debug ELF. Entry '
                          'cycles include possible IRQ dispatch; no call-stack count, branch cost, '
                          'exclusive helper cost, removable latency or firmware equivalence.')
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def run(root: Path) -> dict:
    base = root / 'uart-command-pc/full'
    result = count_entries(debug_elf=base / 'source/debug.elf',
                           mapping=json.loads((base / 'source/attribution.json').read_text()),
                           windows=json.loads((base / 'pc-windows.json').read_text()),
                           summary=json.loads((base / 'summary.json').read_text()))
    (base / 'helper-entry-pcs.json').write_text(json.dumps(result, indent=2) + '\n')
    return result
