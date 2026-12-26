"""Optionally associate bounded post-UART PC hotspots with exact debug-Flash lines.

A separately compiled -g ELF is used ONLY if its entire Flash matches the
candidate HEX. DWARF associations are not source-line timing or call stacks;
the residual beyond 128 PCs in each window remains explicitly unattributed.
"""
from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
import subprocess
from pathlib import Path

from tools.attribute_avr_startup import attribute_lines, identical_flash


def attribute_window_lines(candidate: Path, source: Path, windows: dict, output: Path,
                           *, compiler: str = 'avr-g++', objcopy: str = 'avr-objcopy',
                           addr2line: str = 'avr-addr2line', max_pcs: int = 4096) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    report = {'status': 'unavailable', 'equivalence_proven': False}
    try:
        digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
        rows = [r for r in windows['rows'] if r['firmware'] == 'reconstructed']
        if (windows['status'] != 'diagnostic_only' or
                windows['candidate_sha256'] != digest or len(rows) < 1 or
                not source.is_file() or source.name not in ('io_candidate.cpp', 'generated.cpp')):
            raise ValueError('Candidate HEX, diagnostic windows or saved source unavailable')
        elf, extracted = output / 'debug.elf', output / 'debug.hex'
        subprocess.run([compiler, '-mmcu=atmega2560', '-DF_CPU=16000000UL', '-Os', '-Wall',
                        '-std=c++14', '-g', '-o', str(elf), str(source)],
                       capture_output=True, text=True, check=True, timeout=180)
        subprocess.run([objcopy, '-O', 'ihex', '-R', '.eeprom', str(elf), str(extracted)],
                       capture_output=True, text=True, check=True, timeout=30)
        if not identical_flash(candidate, extracted):
            raise ValueError('Separately compiled debug ELF Flash differs from observed HEX')
        pcs = sorted({entry['pc_word'] for row in rows for entry in row['top_pcs']})
        if (max_pcs not in (4096, 32768) or not pcs or len(pcs) > max_pcs or
                any(type(pc) is not int or pc < 0 for pc in pcs)):
            raise ValueError('Unbounded or invalid candidate PC list')
        locations, functions = {}, {}
        for offset in range(0, len(pcs), 1024):
            batch = pcs[offset:offset + 1024]
            response = subprocess.run([addr2line, '-f', '-C', '-e', str(elf),
                                       *(f'0x{pc * 2:x}' for pc in batch)],
                                      capture_output=True, text=True, check=True, timeout=120)
            lines = response.stdout.splitlines()
            if len(lines) != len(batch) * 2:
                raise ValueError('addr2line did not return a function/location for each PC batch')
            locations.update(zip(batch, lines[1::2]))
            functions.update(zip(batch, lines[0::2]))
        source_text = source.read_text(encoding='utf-8')
        selected = []
        for row in rows:
            ranked = row['top_pcs']
            attribution = attribute_lines(ranked, [locations[item['pc_word']] for item in ranked],
                                          source_text, source_filename=source.name)
            tail = None
            if len(ranked) > 128:
                later = ranked[128:512]
                tail = attribute_lines(later, [locations[item['pc_word']] for item in later],
                                       source_text, source_filename=source.name)
            deep = None
            if len(ranked) > 512:
                additional = ranked[512:2048]
                deep = attribute_lines(additional, [locations[item['pc_word']] for item in additional],
                                       source_text, source_filename=source.name)
            scheduled = None
            if 'top_pc_scheduled_cycles' in row:
                counts = row['top_pc_scheduled_cycles']
                if (len(counts) != len(ranked) or
                        any(type(c) not in (int, float) or not math.isfinite(c) or
                            int(c) != c or c < pc['steps'] for c, pc in zip(counts, ranked)) or
                        row['other_scheduled_cycles'] < row['other_steps'] or
                        sum(counts) + row['other_scheduled_cycles'] != row['total_scheduled_cycles']):
                    raise ValueError('Incomplete PC scheduled-cycle histogram')
                cycle_ranked = [{'pc_word': pc['pc_word'], 'steps': count}
                                for pc, count in zip(ranked, counts)]
                cycle_assoc = attribute_lines(cycle_ranked,
                                             [locations[item['pc_word']] for item in ranked],
                                             source_text, source_filename=source.name)
                named = Counter()
                for pc, count in zip(ranked, counts):
                    function = functions[pc['pc_word']]
                    if not isinstance(function, str) or not function or len(function) > 200:
                        raise ValueError('Invalid bounded addr2line function name')
                    named[function] += int(count)
                if sum(named.values()) != sum(counts) or len(named) > 1024:
                    raise ValueError('Unbounded function labels or lost scheduled cycles')
                scheduled = {'ranked_scheduled_cycles': cycle_assoc['ranked_pc_steps'],
                             'mapped_cpp_scheduled_cycles': cycle_assoc['mapped_cpp_steps'],
                             'unmapped_ranked_scheduled_cycles': cycle_assoc['unmapped_steps'],
                             'top_cpp_scheduled_cycle_associations': cycle_assoc['top_cpp_lines'][:8],
                             'function_scheduled_cycle_associations':
                                 [[function, cycles] for function, cycles in named.most_common()]}

            selected.append({'command_index': row['command_index'],
                             'total_steps': row['total_steps'],
                             'other_steps_not_in_top_128': row['other_steps'] if len(ranked) <= 128 else None,
                             'other_steps_not_in_ranked_list': row['other_steps'],
                             'ranked_pc_steps': attribution['ranked_pc_steps'],
                             'mapped_cpp_steps': attribution['mapped_cpp_steps'],
                             'exact_ir_comment_steps': attribution['exact_ir_comment_steps'],
                             'unmapped_ranked_steps': attribution['unmapped_steps'],
                             'top_ir_addresses': attribution['top_ir_addresses'][:8],
                             'top_cpp_lines': attribution['top_cpp_lines'][:8],
                             **({'scheduled_cycle_associations': scheduled} if scheduled is not None else {}),
                             **({'rank_129_512': {
                                 'ranked_pc_steps': tail['ranked_pc_steps'],
                                 'mapped_cpp_steps': tail['mapped_cpp_steps'],
                                 'unmapped_steps': tail['unmapped_steps'],
                                 'top_cpp_lines': tail['top_cpp_lines'][:8],
                                 'top_ir_addresses': tail['top_ir_addresses'][:8]}}
                                if tail is not None else {}),
                             **({'rank_513_2048': {
                                 'ranked_pc_steps': deep['ranked_pc_steps'],
                                 'mapped_cpp_steps': deep['mapped_cpp_steps'],
                                 'unmapped_steps': deep['unmapped_steps'],
                                 'top_cpp_lines': deep['top_cpp_lines'][:8],
                                 'top_ir_addresses': deep['top_ir_addresses'][:8]}}
                                if deep is not None else {})})
        report.update(status='diagnostic_only', candidate_sha256=digest,
                      debug_flash_identical=True, source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                      windows=selected,
                      scope='Only bounded top-ranked candidate PC steps per selected UART-to-output window; '
                            'ranks 129..512 and 513..2048 reported separately when present. '
                            'Separate -g ELF with identical program Flash, exact DWARF file/line and '
                            'IR comment on that line. Other steps remain unclassified. '
                            'No per-line time, call stack, parser cost, hardware identity or equivalence.')
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        report['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    (output / 'attribution.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    return report
