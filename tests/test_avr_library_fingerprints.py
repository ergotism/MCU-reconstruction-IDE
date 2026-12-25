"""ELF-grounded exact bytes never become a HEX-only ownership claim."""
import json
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
from intelhex import IntelHex

from tools import avr_library_fingerprints as fp


def _sample(tmp_path, label, offset, pattern, symbol='HardwareSerial::begin(unsigned long)'):
    firmware = tmp_path / f'{label}.hex'
    image = IntelHex()
    for addr in range(100):
        image[addr] = 0xFE
    for index, value in enumerate(pattern):
        image[offset + index] = value
    image.write_hex_file(str(firmware))
    elf = tmp_path / f'{label}.elf'
    elf.write_bytes(label.encode())
    return {'label': label, 'elf': str(elf), 'hex': str(firmware)}, symbol


def test_multi_build_training_and_holdout_elf_ground_truth(tmp_path, monkeypatch):
    pattern = bytes(range(32))
    left, name = _sample(tmp_path, 'one', 8, pattern)
    right, _ = _sample(tmp_path, 'two', 16, pattern)
    held, _ = _sample(tmp_path, 'three', 24, pattern)
    target, _ = _sample(tmp_path, 'unknown', 40, pattern)
    control, _ = _sample(tmp_path, 'control', 48, pattern)
    addresses = {'one': 8, 'two': 16, 'three': 24, 'control': 48}

    def nm(args, **kwargs):
        if args[0] == 'avr-objcopy':
            shutil.copyfile(Path(args[-2]).with_suffix('.hex'), args[-1])
            return SimpleNamespace(stdout='')
        label = args[-1].split('/')[-1].split('.')[0]
        return SimpleNamespace(stdout=f'{addresses[label]:08x} 00000020 T {name}\n')

    monkeypatch.setattr(fp.subprocess, 'run', nm)
    report = fp.train_and_check([left, right], [held], prefixes=['HardwareSerial::'],
                                targets=[{'label': 'unknown', 'hex': target['hex']}],
                                controls=[control])
    assert report['status'] == 'diagnostic_only'
    assert report['exact_multi_build_patterns'] == 1
    assert report['control_checks'][0]['classification'] == 'elf_confirmed_exact'
    assert report['validated_fingerprints'][0]['code_hex'] == pattern.hex()
    assert report['validated_fingerprints'][0]['verified_holdouts'] == ['three']
    check = report['holdout_checks'][0]
    assert check['matches_at_byte_addresses'] == [24]
    assert check['classification'] == 'elf_confirmed_exact'
    assert report['hex_only_targets'][0]['patterns'][0]['matches_at_byte_addresses'] == [40]
    assert report['hex_only_targets'][0]['patterns'][0]['classification'] == 'exact_byte_candidate_not_proof'
    assert not report['equivalence_proven']
    addresses['control'] = 50
    wrong_control = fp.train_and_check([left, right], [held], controls=[control],
                                      targets=[{'label': 'unknown', 'hex': target['hex']}])
    assert wrong_control['control_checks'][0]['classification'] == 'unattributed_hex_hit'
    assert wrong_control['validated_fingerprints'] == []
    assert wrong_control['hex_only_targets'][0]['patterns'] == []
    # A byte hit without an ELF symbol at its position is not called library ownership.
    addresses['three'] = 50
    report = fp.train_and_check([left, right], [held], targets=[{'label': 'unknown', 'hex': target['hex']}])
    assert report['holdout_checks'][0]['classification'] == 'unattributed_hex_hit'
    assert report['hex_only_targets'][0]['patterns'] == []  # holdout false positive disables label
    assert report['validated_fingerprints'] == []


def test_nonidentical_bytes_aliases_and_duplicate_builds_refuse_labels(tmp_path, monkeypatch):
    pattern = bytes(range(32))
    left, _ = _sample(tmp_path, 'one', 8, pattern)
    other, _ = _sample(tmp_path, 'two', 16, pattern)
    held, _ = _sample(tmp_path, 'three', 24, bytes(reversed(pattern)))
    def nm(args, **kwargs):
        if args[0] == 'avr-objcopy':
            shutil.copyfile(Path(args[-2]).with_suffix('.hex'), args[-1])
            return SimpleNamespace(stdout='')
        return SimpleNamespace(stdout='00000008 00000020 T HardwareSerial::begin(unsigned long)\n')
    monkeypatch.setattr(fp.subprocess, 'run', nm)
    report = fp.train_and_check([left, other], [held])
    assert report['exact_multi_build_patterns'] == 0  # second ELF address is wrong
    with pytest.raises(ValueError, match='distinct'):
        fp.train_and_check([left, left], [held])
    assert fp.parse_text_symbols('00000008 00000020 T A\n00000010 00000020 T A\n') == {}
    assert fp.parse_text_symbols('00000009 00000020 T odd\n00000008 00000010 T too_short\n') == {}


def test_elf_hex_flash_identity_is_required_before_any_name(tmp_path, monkeypatch):
    pattern = bytes(range(32))
    one, _ = _sample(tmp_path, 'one', 8, pattern)
    two, _ = _sample(tmp_path, 'two', 16, pattern)
    held, _ = _sample(tmp_path, 'three', 24, pattern)
    def wrong_flash(args, **kwargs):
        if args[0] == 'avr-objcopy':
            shutil.copyfile(held['hex'], args[-1])
        return SimpleNamespace(stdout='00000008 00000020 T Symbol\n')
    monkeypatch.setattr(fp.subprocess, 'run', wrong_flash)
    with pytest.raises(ValueError, match='ELF program Flash differs'):
        fp.train_and_check([one, two], [held])


def test_known_elf_disassembly_marks_instruction_boundaries_only():
    text = ('Disassembly of section .text:\n'
            '  67e:\tcall\t0x2fc\n'
            '  682:\trcall\t.+4\n'
            '  686:\t.word 0x940e\n'
            'Disassembly of section .data:\n'
            '  688:\t. word call\n')
    assert fp.parse_elf_disassembled_calls(text) == {0x67e, 0x682}


def test_hex_only_possible_direct_calls_are_encodings_not_execution():
    # RCALL at byte 0 -> word 4 (+3); CALL at byte 16 -> word 4.
    # A word-aligned CALL with a missing second word must not count.
    image = SimpleNamespace(byte_map={
        0: 0x03, 1: 0xD0,  # rcall +3
        8: 0x00, 9: 0x00,
        16: 0x0E, 17: 0x94, 18: 0x04, 19: 0x00,  # call 0x000004 (word)
        24: 0x0E, 25: 0x94,
        28: 0xFB, 29: 0xDF,  # rcall -5 -> word 10 (not target)
        32: 0xEE, 33: 0xFF, 34: 0xEE, 35: 0xFF,
    })
    assert fp.possible_direct_call_sites(image, 8) == {
        'possible_direct_call_byte_addresses': [0, 16],
        'possible_direct_call_sites_truncated': False,
    }
    assert fp.possible_direct_call_sites(image, 10)['possible_direct_call_byte_addresses'] == []
    # Negative displacement and full 22-bit CALL target (Mega upper Flash).
    image.byte_map[28] = 0xF9  # -7: pc word 14 + 1 - 7 = 8
    assert fp.possible_direct_call_sites(image, 16)['possible_direct_call_byte_addresses'] == [28]
    image.byte_map.update({40: 0x0F, 41: 0x94, 42: 0x00, 43: 0x00})
    assert fp.possible_direct_call_sites(image, 0x20000)['possible_direct_call_byte_addresses'] == [40]
    with pytest.raises(ValueError, match='even'):
        fp.possible_direct_call_sites(image, 9)


def test_missing_or_untrusted_manifest_fails_closed(tmp_path):
    manifest = tmp_path / 'training.json'
    manifest.write_text(json.dumps({'training': [], 'holdouts': []}))
    result = fp.write_report(manifest, tmp_path / 'report.json')
    assert result['status'] == 'not_verified'
    assert 'Two training builds' in result['reason']
