"""Static scope of dead flag writes in the *current* IR C++ emitter.

Counts are source sites, not executed instructions or cycles. No optimization
is performed; changing inline AVR asm needs a separately built HEX and I/O
comparison before adoption.
"""
from __future__ import annotations

from core.analysis.ir_cpp_emitter import _Translator, _flags_written


def audit_flag_liveness(program) -> dict:
    translator = _Translator(program)
    written_sites = dead_sites = live_sites = 0
    sample = []
    for function in program.functions.values():
        live = translator.live_flags(function)
        for address in function.addresses:
            record = program.records.get(address)
            if not record:
                continue
            flags = _flags_written(record['mnemonic'], record['operands'])
            if not flags:
                continue
            written_sites += 1
            if flags & live[address]:
                live_sites += 1
            else:
                dead_sites += 1
                if len(sample) < 12:
                    sample.append({'function_entry': f'0x{function.entry:04X}',
                                   'pc': f'0x{address:04X}', 'mnemonic': record['mnemonic']})
    return {'status': 'static_diagnostic_only', 'equivalence_proven': False,
            'flag_writing_function_pc_sites': written_sites,
            'no_live_written_flags_sites': dead_sites,
            'live_written_flags_sites': live_sites,
            'dead_site_examples': sample,
            'scope': 'IR function-PC site count, not dynamic hits or time; calls/returns '
                     'and ISR behavior may require flags; no code transformation'}
