"""Optional, inspectable I/O-oriented view of the already emitted IR C++.

This stage does NOT infer high-level Arduino APIs, change the virtual machine,
correct clock timing, or certify functional equivalence. It names only static
I/O operands whose address is independently known from IR and MCU metadata;
all dynamic/unknown accesses retain the original generated statements.
It is a separate compilable candidate for automated two-HEX I/O comparison.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from core.analysis.avr_hardware_defs import get_hardware_defs
from core.analysis.dataflow import parse_imm
from core.analysis.ir_cpp_emitter import CppEmitResult
from core.analysis.ir_program import IRProgram
from core.analysis.ir_structured_loops import structure_copy_loops


@dataclass(frozen=True)
class BehavioralCppResult:
    code: str | None
    problems: tuple[str, ...] = ()
    named_accesses: int = 0
    structured_loops: int = 0

    @property
    def ok(self) -> bool:
        return self.code is not None


_MARKER = '// IR I/O view: candidate only; external behavior and timing NOT_VERIFIED.'
_LOCATION = re.compile(r'// (?P<pc>[0-9A-F]{4,6}): (?P<mnemonic>\w+)\b')
_STATIC = {'in', 'out', 'sbi', 'cbi', 'sbis', 'sbic', 'lds', 'sts'}


def emit_behavioral_cpp(program: IRProgram, emitted: CppEmitResult) -> BehavioralCppResult:
    if not emitted.ok or emitted.problems or emitted.unsupported:
        return BehavioralCppResult(None, ('IR C++ translation incomplete; no I/O candidate emitted',))
    code = emitted.code
    if not code or _MARKER in code or code.count('namespace fw {\n') != 1:
        return BehavioralCppResult(None, ('Unknown or already transformed IR C++ layout',))
    hw = get_hardware_defs(program.mcu_type)
    names: dict[str, tuple[int, int]] = {}
    changes = 0
    lines = []
    for line in code.splitlines():
        match = _LOCATION.search(line)
        if match and (record := program.records.get(int(match['pc'], 16))):
            mnemonic = record['mnemonic']
            ops = record['operands']
            if mnemonic == match['mnemonic'] and mnemonic in _STATIC:
                is_io = mnemonic in {'in', 'out', 'sbi', 'cbi', 'sbis', 'sbic'}
                operand = (ops[1] if mnemonic == 'in' else ops[0]) if ops else ''
                address = parse_imm(operand)
                info = (hw.lookup_io(address) if is_io else hw.lookup_mem(address)) if address is not None else None
                if info and re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', info.name):
                    width = 8 if is_io else 16
                    symbolic = ('io_' if is_io else 'mem_') + info.name
                    literal = f'0x{address:02X}'
                    access = ('_SFR_IO8' if is_io else '_SFR_MEM8') + f'({literal})'
                    # Only rewrite the *actual* direct hardware expression,
                    # never a comment, dynamic mem_write or virtual SREG/SP.
                    instruction = line.split('  // ', 1)[0]
                    if access in instruction:
                        if symbolic in names and names[symbolic] != (address, width):
                            return BehavioralCppResult(None, (f'Conflicting register name: {symbolic}',))
                        names[symbolic] = (address, width)
                        line = line.replace(access, access.replace(literal, symbolic), 1)
                        changes += 1
                    elif '_SFR_IO8(' in instruction or '_SFR_MEM8(' in instruction:
                        return BehavioralCppResult(None, (f'Static I/O operand differs from IR at {match["pc"]}',))
        lines.append(line)
    if not changes:
        # No lies about readable hardware accesses when all paths are dynamic.
        return BehavioralCppResult(None, ('No statically identified direct I/O access in emitted C++',))
    code = '\n'.join(lines) + '\n'
    declarations = ['// Static register addresses from IR and selected MCU metadata; not I/O equivalence.']
    for name, (address, width) in sorted(names.items()):
        declarations.append(f'constexpr uint{width}_t {name} = 0x{address:02X};')
    code = code.replace('namespace fw {\n',
                        'namespace fw {\n\n' + '\n'.join(declarations) + '\n', 1)
    # Place a compact, reviewable per-function I/O inventory next to the
    # existing function header. It is an *observed static operand inventory*,
    # not a proof of execution or a claim about dynamic pointer accesses.
    summaries = {}
    headers = code.splitlines()
    for function in program.functions.values():
        accesses = []
        for address in function.addresses:
            record = program.records[address]
            mnemonic, ops = record['mnemonic'], record['operands']
            if mnemonic not in _STATIC or not ops:
                continue
            is_io = mnemonic in {'in', 'out', 'sbi', 'cbi', 'sbis', 'sbic'}
            index = 1 if mnemonic == 'in' else 0
            if index >= len(ops) or (value := parse_imm(ops[index])) is None:
                continue
            info = hw.lookup_io(value) if is_io else hw.lookup_mem(value)
            if info:
                direction = ('read' if mnemonic in {'in', 'lds', 'sbis', 'sbic'} else 'write')
                access = f'{info.name} {direction}'
                if access not in accesses:
                    accesses.append(access)
        if accesses:
            header = f'// {function.name} @ 0x{function.entry:04X}'
            matches = [line for line in headers if line.startswith(header)]
            if len(matches) != 1:
                return BehavioralCppResult(None, (f'Function header not unique: {header}',))
            summaries[matches[0]] = '// Static I/O operands (not all dynamic accesses): ' + ', '.join(accesses)
    code = '\n'.join(line + ('\n' + summaries[line] if line in summaries else '')
                     for line in code.splitlines()) + '\n'
    try:
        structured = structure_copy_loops(program, code)
    except ValueError as exc:
        return BehavioralCppResult(None, (f'CFG loop conversion refused: {exc}',))
    code = structured.code
    notice = '\n'.join((
        _MARKER,
        '// This is readable *low-level* C++, not recovered user source or a new firmware model.',
        '// Direct I/O accesses have named addresses. Eligible one-entry copy loops use do/while,',
        '// retaining each original statement and loop_sync. Other CFG, virtual state and ISR',
        '// stay unchanged. This source is NOT bit-exact and is not timing-matched.',
        '// Build a separate HEX and compare both HEX images in the same SimulIDE circuit:',
        '// use terminal inputs after observed startup, then inspect RX, UART and VCD differences.',
    ))
    return BehavioralCppResult(notice + '\n' + code, named_accesses=changes,
                               structured_loops=structured.count)
