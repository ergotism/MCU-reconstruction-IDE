"""Fixture-specific reference locations remain fail-closed, never library labels."""
import hashlib

import pytest
from intelhex import IntelHex

from tools.watch_reference_flash import select_flash_watch


def _inputs(tmp_path):
    hex_path = tmp_path / 'reference.hex'
    image = IntelHex()
    for address in range(128):
        image[address] = 0xFF
    # At byte 64, CALL to word 4 (byte 8), with a 32-byte occupied span.
    for address in range(8, 40):
        image[address] = address & 0xff
    for address, byte in zip((64, 65, 66, 67), (0x0e, 0x94, 0x04, 0x00)):
        image[address] = byte
    image.write_hex_file(str(hex_path))
    sums = tmp_path / 'SHA256SUMS.txt'
    sums.write_text(f'{hashlib.sha256(hex_path.read_bytes()).hexdigest()}  reference.hex\n')
    return hex_path, sums, [{'label': 'unknown-exact-span', 'entry_byte': 8, 'size': 32,
                             'possible_direct_call_byte_addresses': [64]}]


def test_selects_only_checksum_attested_bytes_and_direct_encodings(tmp_path):
    image, sums, candidates = _inputs(tmp_path)
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    result = select_flash_watch(image, sums, candidates, digest)
    assert result['watch_flash_byte_addresses'] == [8, 64]
    assert result['labels']['64'].endswith('possible-direct-call')
    assert result['reference_hex_sha256'] == hashlib.sha256(image.read_bytes()).hexdigest()
    candidates[0]['possible_direct_call_byte_addresses'] = [66]
    with pytest.raises(ValueError, match='encodings differ'):
        select_flash_watch(image, sums, candidates, digest)


def test_wrong_or_missing_reference_fails_closed(tmp_path):
    image, sums, candidates = _inputs(tmp_path)
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match='independently pinned'):
        select_flash_watch(image, sums, candidates, '0' * 64)
    sums.write_text('0' * 64 + '  reference.hex\n')
    with pytest.raises(ValueError, match='digest'):
        select_flash_watch(image, sums, candidates, digest)
    sums.write_text(hashlib.sha256(image.read_bytes()).hexdigest() + '  reference.hex\n')
    candidates[0]['size'] = 513
    with pytest.raises(ValueError, match='Invalid candidate'):
        select_flash_watch(image, sums, candidates, digest)
    candidates[0]['size'] = 32
    candidates[0]['entry_byte'] = 110
    with pytest.raises(ValueError, match='missing HEX'):
        select_flash_watch(image, sums, candidates, digest)
