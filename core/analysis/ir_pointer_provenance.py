"""Bounded IR-CFG reaching writers for X/Y/Z data-memory accesses.

This is *syntactic provenance*, not an effective-address calculation or a
runtime trace. In particular, an ISR, indirect control flow, memory aliases,
unknown calls and compiler provenance cannot be established from these sets.
No pointer access or generated instruction is rewritten on this evidence.
"""
from __future__ import annotations

from collections import deque

from core.analysis.dataflow import parse_disp_operand, parse_ptr_operand, parse_reg
from core.analysis.ir_program import IRProgram, successor_addresses

_POINTER_REGS = (26, 27, 28, 29, 30, 31)
_UNKNOWN = -1
_OVERFLOW = -2
_MAX_WRITERS = 8
_MAX_STEPS = 200_000


def _join(left: frozenset[int], right: frozenset[int]) -> frozenset[int]:
    values = left | right
    if _OVERFLOW in values or len(values) > _MAX_WRITERS:
        return frozenset({_OVERFLOW})
    return values


def _site(program: IRProgram, address: int, function: str,
          incoming: dict[int, frozenset[int]]) -> dict | None:
    record = program.records[address]
    mnemonic, ops = record['mnemonic'], record['operands']
    if mnemonic not in {'ld', 'ldd', 'st', 'std'} or len(ops) != 2:
        return None
    operand = ops[1] if mnemonic in {'ld', 'ldd'} else ops[0]
    pointer = parse_ptr_operand(operand)
    displaced = parse_disp_operand(operand)
    low = pointer[0] if pointer else displaced[0] if displaced else None
    if low not in (26, 28, 30):
        return {'pc': f'0x{address:04X}', 'function': function,
                'pointer_operand': operand, 'status': 'unsupported-pointer-form'}
    result = {'pc': f'0x{address:04X}', 'function': function,
              'pointer_operand': operand, 'pair': {26: 'X', 28: 'Y', 30: 'Z'}[low],
              'status': 'writer-sites-only', 'register_writers': {}}
    # Each byte is independent. A postincrement on *this* instruction is a
    # writer only for its successors, never for its own effective address.
    for reg in (low, low + 1):
        values = incoming[reg]
        result['register_writers'][f'r{reg}'] = {
            'pcs': [f'0x{pc:04X}' for pc in sorted(values) if pc >= 0],
            'unknown_entry_or_call': _UNKNOWN in values,
            'over_limit': _OVERFLOW in values,
        }
    # Existing reachability analysis may have inferred a constant or a loop
    # range. Carry its *provenance category* as a hypothesis, never its guessed
    # address as an attested I/O mapping. No code generation uses this field.
    result['prior_ir_hypotheses'] = [
        {'source': effect.get('source', 'unknown'),
         'space_hypothesis': effect.get('space', 'unknown'),
         'resolved_by_prior_analysis': effect.get('resolved') is True}
        for effect in record.get('memory_effects', [])
    ]
    result['scope'] = ('Possible preceding IR register writes on intraprocedural CFG paths; '
                       'not pointer values, runtime addresses, memory effects or ISR proof')
    return result


def pointer_writer_sites(program: IRProgram) -> list[dict]:
    """Report all pointer sites; abort attribution on a worklist budget hit."""
    result = []
    for function in program.functions.values():
        order = function.addresses
        if not order:
            continue
        addresses = set(order)
        successors = {pc: [next_pc for next_pc in successor_addresses(
            pc, program.records, program.flash, function.indirect) if next_pc in addresses]
            for pc in order}
        initial = {reg: frozenset({_UNKNOWN}) for reg in _POINTER_REGS}
        before: dict[int, dict[int, frozenset[int]]] = {function.entry: initial}
        queue = deque([function.entry])
        queued = {function.entry}
        steps = 0
        while queue and steps < _MAX_STEPS:
            steps += 1
            pc = queue.popleft()
            queued.discard(pc)
            rec = program.records[pc]
            outgoing = dict(before[pc])
            if rec['mnemonic'] in {'call', 'rcall', 'icall', 'eicall'}:
                # Never rely on an ABI for an arbitrary uploaded firmware.
                outgoing = dict(initial)
            else:
                for written in rec.get('register_writes', []):
                    reg = parse_reg(written)
                    if reg in outgoing:
                        outgoing[reg] = frozenset({pc})
            for next_pc in successors[pc]:
                old = before.get(next_pc)
                if old is None:
                    before[next_pc] = dict(outgoing)
                    changed = True
                else:
                    merged = {reg: _join(old[reg], outgoing[reg]) for reg in _POINTER_REGS}
                    changed = merged != old
                    if changed:
                        before[next_pc] = merged
                if changed and next_pc not in queued:
                    queue.append(next_pc)
                    queued.add(next_pc)
        if queue:
            # A partial fixed point must not be presented as exhaustive.
            before = {}
        for pc in order:
            incoming = before.get(pc)
            if incoming is None:
                incoming = dict(initial)
            site = _site(program, pc, function.name, incoming)
            if site is not None:
                if queue:
                    site['status'] = 'budget-exceeded'
                result.append(site)
    return result
