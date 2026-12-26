"""A byte-identical existing HEX is not a current editor/MCU/clock build."""
import hashlib
import json

from core.cpp_compiler import build_info_path, stale_build_reason


def _built(tmp_path):
    path = tmp_path / 'reconstructed.hex'
    path.write_text(':00000001FF\n')
    source = 'int main() { return 0; }\n'
    build_info_path(path).write_text(json.dumps({
        'status': 'ok', 'hex_sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
        'source_sha256': hashlib.sha256(source.encode()).hexdigest(),
        'mcu': 'atmega2560', 'f_cpu': 16_000_000}))
    return path, source


def test_editor_target_and_clock_all_have_to_match_the_build(tmp_path):
    path, source = _built(tmp_path)
    assert stale_build_reason(path, source, mcu_type='atmega2560', f_cpu=16_000_000) is None
    assert 'C++' in stale_build_reason(path, source + '// changed',
                                         mcu_type='atmega2560', f_cpu=16_000_000)
    assert 'MCU' in stale_build_reason(path, source, mcu_type='atmega328p', f_cpu=16_000_000)
    assert 'Частота' in stale_build_reason(path, source, mcu_type='atmega2560', f_cpu=8_000_000)
    assert 'Частота' in stale_build_reason(path, source, mcu_type='atmega2560', f_cpu=True)
    path.write_text(':0100000000FF\n:00000001FF\n')
    assert 'изменён' in stale_build_reason(path, source, mcu_type='atmega2560', f_cpu=16_000_000)


def test_missing_target_metadata_fails_closed_when_target_requested(tmp_path):
    path, source = _built(tmp_path)
    meta = build_info_path(path)
    info = json.loads(meta.read_text())
    info.pop('mcu')
    meta.write_text(json.dumps(info))
    assert 'MCU' in stale_build_reason(path, source, mcu_type='atmega2560')
    info['mcu'] = 'atmega2560'
    info.pop('f_cpu')
    meta.write_text(json.dumps(info))
    assert 'Частота' in stale_build_reason(path, source, mcu_type='atmega2560', f_cpu=16_000_000)
