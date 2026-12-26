"""Attest files of one freshly generated C++ -> HEX diagnostic build.

This checks input, emitted source, compilation manifest and output identity.
It does NOT establish that an arbitrary source is semantically correct or that
its generator version equals a previous IDE installation's version.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from core.cpp_compiler import build_info_path


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def attest_generated_build(original: Path, output: Path, *, mcu: str, f_cpu: int) -> dict:
    original, output = Path(original), Path(output)
    if not isinstance(mcu, str) or not mcu or type(f_cpu) is not int or f_cpu <= 0:
        raise ValueError('Valid build target and clock required')
    diagnostic = json.loads((output / 'diagnostic.json').read_text())
    source = output / 'generated.cpp'
    firmware = output / 'candidate.hex'
    meta = json.loads(build_info_path(firmware).read_text())
    expected = {'original_sha256': digest(original),
                'source_sha256': digest(source), 'candidate_sha256': digest(firmware)}
    if (diagnostic.get('status') != 'candidate_unverified' or
            diagnostic.get('diagnostic_runtime_order') != 'current' or
            diagnostic.get('input_sha256') != expected['original_sha256'] or
            diagnostic.get('candidate_sha256') != expected['candidate_sha256'] or
            diagnostic.get('mcu') != mcu or diagnostic.get('f_cpu') != f_cpu or
            meta.get('status') != 'ok' or
            meta.get('source_sha256') != expected['source_sha256'] or
            meta.get('hex_sha256') != expected['candidate_sha256'] or
            meta.get('mcu') != mcu or meta.get('f_cpu') != f_cpu):
        raise ValueError('Reconstructed HEX is not attested to current emitted C++, input HEX and MCU clock')
    return {'status': 'candidate_unverified', 'equivalence_proven': False,
            **expected, 'mcu': mcu, 'f_cpu': f_cpu,
            'scope': 'Build-file identity only, not behavior or generator-version provenance'}
