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
