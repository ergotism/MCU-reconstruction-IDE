"""Optional, inspectable I/O-oriented view of the already emitted IR C++.

This stage does NOT infer high-level Arduino APIs, change the virtual machine,
correct clock timing, or certify functional equivalence. It names only static
I/O operands whose address is independently known from IR and MCU metadata;
all dynamic/unknown accesses retain the original generated statements. A
separate IR-backed source inventory lists static sites and unresolved pointer
sites, never inferring circuit pin wiring or execution coverage.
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
    io_sites: tuple[dict, ...] = ()
    unresolved_pointer_sites: tuple[dict, ...] = ()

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
    sites: list[dict] = []
    owners: dict[int, list[str]] = {}
    for function in program.functions.values():
        for address in function.addresses:
            owners.setdefault(address, []).append(function.name)
    pointer_sites = tuple({'pc': f'0x{address:04X}', 'function': function.name,
                           'mnemonic': program.records[address]['mnemonic']}
                          for function in program.functions.values()
                          for address in function.addresses
                          if program.records[address]['mnemonic'] in {'ld', 'ldd', 'st', 'std'})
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
                        pc = int(match['pc'], 16)
                        site = {'pc': f'0x{pc:04X}', 'functions': owners.get(pc, []),
                                'mnemonic': mnemonic, 'register': info.name,
                                'address_space': 'io' if is_io else 'data',
                                'address': address,
                                'access': ('test-bit' if mnemonic in {'sbis', 'sbic'} else
                                           'set-bit' if mnemonic == 'sbi' else
                                           'clear-bit' if mnemonic == 'cbi' else
                                           'read' if mnemonic in {'in', 'lds'} else 'write')}
                        if mnemonic in {'sbis', 'sbic', 'sbi', 'cbi'} and len(ops) == 2:
                            bit = parse_imm(ops[1])
                            if bit is None or not 0 <= bit <= 7 or instruction.count(f'_BV({bit})') != 1:
                                return BehavioralCppResult(None, (f'Bit operand differs from IR at {match["pc"]}',))
                            label = hw.bit_label(info, bit)
                            site['bit'] = bit
                            site['bit_label'] = label.split(' (', 1)[0]
                            # Pin labels come from an MCU/Arduino profile, not
                            # from the user's actual circuit or netlist.
                            if info.port_letter:
                                site['profile_pin_hint'] = hw.pin_label(info.port_letter, bit)
                            line += f'  // bit {site["bit_label"]}; profile hint only'
                        sites.append(site)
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
        for site in sites:
            if function.name not in site['functions']:
                continue
            label = (f'{site["register"]}.{site["bit_label"]}' if 'bit_label' in site
                     else site['register'])
            access = f'{label} {site["access"]}'
            if access not in accesses:
                accesses.append(access)
        unknown = sum(site['function'] == function.name for site in pointer_sites)
        if accesses or unknown:
            header = f'// {function.name} @ 0x{function.entry:04X}'
            matches = [line for line in headers if line.startswith(header)]
            if len(matches) != 1:
                return BehavioralCppResult(None, (f'Function header not unique: {header}',))
            summary = '// Static I/O sites (not an execution trace): ' + (', '.join(accesses) or 'none named')
            if unknown:
                summary += f'; {unknown} pointer data accesses (may reach I/O, not resolved)'
            summaries[matches[0]] = summary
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
        '// Direct I/O sites are named; bit labels are MCU profile hints, not circuit pin proof.',
        '// Pointer data accesses may reach I/O and are NOT resolved by this inventory.',
        '// Eligible copy loops use do/while or preserve a precheck in while(true),',
        '// retaining each original statement and loop_sync. Other CFG, virtual state and ISR',
        '// stay unchanged. This source is NOT bit-exact and is not timing-matched.',
        '// Build a separate HEX and compare both HEX images in the same SimulIDE circuit:',
        '// use terminal inputs after observed startup, then inspect RX, UART and VCD differences.',
    ))
    return BehavioralCppResult(notice + '\n' + code, named_accesses=changes,
                               structured_loops=structured.count,
                               io_sites=tuple(sites), unresolved_pointer_sites=pointer_sites)
