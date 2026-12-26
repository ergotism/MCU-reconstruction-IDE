"""Bounded IR diagnostic for the proposed global-r[32] -> local-register rewrite.

Touched registers are a conservative warning, NOT a proof that any apparently
private register can be localized. Indirect memory aliases, calls, ISR state,
virtual stack and ABI all require a separate semantics-preserving analysis.
"""
from __future__ import annotations

import re

_REG = re.compile(r"r(?:[0-9]|[12][0-9]|3[01])\Z")


def audit_register_sharing(program) -> dict:
    functions = program.functions
    touched: dict[str, set[int]] = {f'r{n}': set() for n in range(32)}
    reads: dict[str, set[int]] = {f'r{n}': set() for n in range(32)}
    writes: dict[str, set[int]] = {f'r{n}': set() for n in range(32)}
    unrecognized = 0
    for entry, function in functions.items():
        for address in function.addresses:
            record = program.records.get(address)
            if record is None:
                unrecognized += 1
                continue
            for name, owners in (('register_reads', reads), ('register_writes', writes)):
                for reg in record.get(name, ()):
                    if not isinstance(reg, str) or not _REG.fullmatch(reg):
                        unrecognized += 1
                        continue
                    owners[reg].add(entry)
                    touched[reg].add(entry)

    def reachable(starts):
        seen = set()
        pending = list(starts)
        while pending:
            entry = pending.pop()
            if entry in seen or entry not in functions:
                continue
            seen.add(entry)
            pending.extend((program.callees_of(entry) & functions.keys()) - seen)
        return seen

    reset = reachable([program.reset_address])
    interrupt = reachable(v.handler for v in program.vectors if v.handler is not None)
    shared = [name for name, owners in touched.items() if len(owners) > 1]
    cross_irq = [name for name, owners in touched.items() if owners & reset and owners & interrupt]
    # Samples bound JSON size on large firmware; all 32 register names are bounded.
    return {
        'status': 'static_diagnostic_only', 'equivalence_proven': False,
        'function_count': len(functions), 'reset_reachable_functions': len(reset),
        'isr_reachable_functions': len(interrupt),
        'registers_touched_in_multiple_functions': shared,
        'registers_touched_on_reset_and_isr_paths': cross_irq,
        'registers_written_on_isr_and_read_on_reset_paths': [
            name for name in touched if writes[name] & interrupt and reads[name] & reset],
        'unrecognized_register_references': unrecognized,
        'scope': 'IR register-use warning only; shared use does not prove same runtime path; '
                 'unshared use does not certify safe local variables or timing gain',
    }
