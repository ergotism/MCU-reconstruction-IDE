"""Build the separate unverified I/O-oriented IR C++ candidate for comparison.

No accepted result asserts firmware equivalence, matching timing, or even a
change in machine code. Re-emission must exactly match the supplied ordinary
IR C++ source before any I/O view is compiled.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from core.analysis.ir_behavioral_cpp import emit_behavioral_cpp
from core.analysis.ir_cpp_emitter import emit_cpp
from core.analysis.ir_program import build_ir_program
from core.analysis.ir_structured_loops import describe_copy_loop_candidates
from core.analysis.ir_pointer_provenance import pointer_writer_sites
from core.backends.avr_backend import AVRBackend
from core.cpp_compiler import CppCompiler


def build(firmware: Path, ordinary_cpp: Path, output: Path, *, mcu: str, f_cpu: int) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    report = {'status': 'not_verified', 'equivalence_proven': False,
              'scope': 'Build-only I/O-oriented candidate; external model requires two-HEX testing'}
    try:
        original = hashlib.sha256(firmware.read_bytes()).hexdigest()
        ordinary = ordinary_cpp.read_text(encoding='utf-8')
        asm = AVRBackend().disassemble(firmware, mcu_type=mcu)['asm_text']
        ir = build_ir_program(asm, mcu_type=mcu, f_cpu=f_cpu)
        emitted = emit_cpp(ir)
        if not emitted.ok or emitted.code != ordinary:
            raise ValueError('Ordinary IR C++ cannot be reproduced from the supplied firmware')
        candidate = emit_behavioral_cpp(ir, emitted)
        if not candidate.ok:
            raise ValueError('; '.join(candidate.problems))
        source = output / 'io_candidate.cpp'
        source.write_text(candidate.code, encoding='utf-8')
        target = output / 'io_candidate.hex'
        compiled = CppCompiler().compile_cpp(candidate.code, target, mcu_type=mcu, f_cpu=f_cpu)
        if not compiled.get('success'):
            raise ValueError(f"Candidate did not compile: {str(compiled.get('error'))[:400]}")
        provenance = pointer_writer_sites(ir)
        if (len(provenance) != len(candidate.pointer_sites) or
                {(site['pc'], site['function']) for site in provenance} !=
                {(site['pc'], site['function']) for site in candidate.pointer_sites}):
            raise ValueError('IR pointer inventory and CFG writer provenance disagree')
        report.update(status='candidate_unverified', source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                      original_sha256=original,
                      candidate_sha256=hashlib.sha256(target.read_bytes()).hexdigest(),
                      named_accesses=candidate.named_accesses,
                      structured_loops=candidate.structured_loops,
                      static_io_sites=list(candidate.io_sites),
                      pointer_sites=provenance,
                      copy_loop_cfg=describe_copy_loop_candidates(ir),
                      source=str(source), firmware=str(target))
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        report['reason'] = f'{type(exc).__name__}: {exc}'[:600]
    (output / 'diagnostic.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    return report
