"""Attestation rejects stale build files even when a HEX exists."""
import hashlib
import json

import pytest

from core.cpp_compiler import build_info_path
from tools.verify_generated_build import attest_generated_build


def _files(tmp_path):
    original = tmp_path / 'original.hex'
    original.write_bytes(b'old hex')
    out = tmp_path / 'build'
    out.mkdir()
    source = out / 'generated.cpp'
    source.write_text('int main() {}\n')
    hex_path = out / 'candidate.hex'
    hex_path.write_bytes(b'new hex')
    sha = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    diag = {'status': 'candidate_unverified', 'diagnostic_runtime_order': 'current',
            'mcu': 'atmega2560', 'f_cpu': 16000000,
            'input_sha256': sha(original), 'candidate_sha256': sha(hex_path)}
    meta = {'status': 'ok', 'mcu': 'atmega2560', 'f_cpu': 16000000,
            'source_sha256': sha(source), 'hex_sha256': sha(hex_path)}
    (out / 'diagnostic.json').write_text(json.dumps(diag))
    build_info_path(hex_path).write_text(json.dumps(meta))
    return original, out, diag, meta


def test_attestation_checks_all_three_files_and_target(tmp_path):
    original, out, diag, meta = _files(tmp_path)
    def attest():
        return attest_generated_build(original, out, mcu='atmega2560', f_cpu=16000000)
    assert attest()['equivalence_proven'] is False
    for file, modified in [(original, b'changed reference'),
                           (out / 'generated.cpp', b'changed source'),
                           (out / 'candidate.hex', b'changed compiled firmware')]:
        previous = file.read_bytes()
        file.write_bytes(modified)
        with pytest.raises(ValueError):
            attest()
        file.write_bytes(previous)
    for name, value in [('diagnostic_runtime_order', 'legacy_control'),
                        ('status', 'compile_failed'), ('mcu', 'atmega328p'),
                        ('f_cpu', 8000000)]:
        changed = {**diag, name: value}
        (out / 'diagnostic.json').write_text(json.dumps(changed))
        with pytest.raises(ValueError):
            attest()
    (out / 'diagnostic.json').write_text(json.dumps(diag))
    meta.pop('f_cpu')
    build_info_path(out / 'candidate.hex').write_text(json.dumps(meta))
    with pytest.raises(ValueError):
        attest()
