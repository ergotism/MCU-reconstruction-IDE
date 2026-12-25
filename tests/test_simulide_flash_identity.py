"""The managed runner must execute the same sparse Intel HEX it attests to."""
import hashlib

import pytest

from core.emulator.simulide_automation import validate_loaded_flash
from core.emulator.simulide_controller import SimulIDEError


def test_loaded_flash_hash_includes_erased_unpopulated_words(tmp_path):
    firmware = tmp_path / 'fw.hex'
    # Data starts at byte 2; the first word remains erased.
    firmware.write_text(':020002000E945A\n:00000001FF\n')
    data = bytes.fromhex('ffff0e94ffff')
    digest = hashlib.sha256(data).hexdigest()
    valid = {'flash_size_words': 3, 'flash_populated_byte_check':
             {'checked': 2, 'mismatched': 0, 'first': []},
             'flash_sha256_before_sim': digest,
             'flash_sha256_after_start': digest,
             'flash_sha256_after_run': digest}
    validate_loaded_flash(valid, firmware)
    for mutation in (
        {'flash_sha256_before_sim': '0' * 64},
        {'flash_sha256_after_start': '0' * 64},
        {'flash_sha256_after_run': '0' * 64},
        {'flash_populated_byte_check': {'checked': 2, 'mismatched': 1, 'first': []}},
        {'flash_size_words': 1},
        {'flash_size_words': True},
    ):
        with pytest.raises(SimulIDEError, match='Flash'):
            validate_loaded_flash({**valid, **mutation}, firmware)


def test_extended_segment_record_is_not_aliased_to_low_flash(tmp_path):
    firmware = tmp_path / 'seg.hex'
    # Type 02: segment 0x1000, physical byte base 0x10000.
    firmware.write_text(':020000021000EC\n:020000000E945C\n:00000001FF\n')
    flash = bytearray(b'\xff') * (0x8001 * 2)
    flash[0x10000:0x10002] = b'\x0e\x94'
    digest = hashlib.sha256(flash).hexdigest()
    valid = {'flash_size_words': 0x8001, 'flash_populated_byte_check':
             {'checked': 2, 'mismatched': 0, 'first': []},
             **{key: digest for key in ('flash_sha256_before_sim',
                                       'flash_sha256_after_start', 'flash_sha256_after_run')}}
    validate_loaded_flash(valid, firmware)
    aliased = bytearray(b'\xff') * len(flash)
    aliased[0:2] = b'\x0e\x94'
    with pytest.raises(SimulIDEError, match='Flash'):
        validate_loaded_flash({**valid, 'flash_sha256_before_sim': hashlib.sha256(aliased).hexdigest()},
                              firmware)
