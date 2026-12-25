"""Select bounded, HEX-only PC watch points for a pinned experiment.

The caller supplies candidate locations established elsewhere. The selection
rechecks Flash occupancy, exact direct-call encodings and a supplied HEX digest;
none of these establishes library ownership, execution or I/O equivalence.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from core.hex_utils import load_firmware_image
from tools.avr_library_fingerprints import possible_direct_call_sites


def select_flash_watch(firmware: Path, checksum: Path, candidates: list[dict],
                       expected_sha256: str) -> dict:
    actual = hashlib.sha256(firmware.read_bytes()).hexdigest()
    if len(expected_sha256) != 64 or actual != expected_sha256:
        raise ValueError('Reference HEX differs from independently pinned experiment digest')
    words = checksum.read_text(encoding='ascii').strip().splitlines()
    if len(words) != 1 or words[0].split() != [actual, firmware.name]:
        raise ValueError('Pinned reference HEX digest does not match its source-build checksum')
    if not 1 <= len(candidates) <= 16:
        raise ValueError('Expected 1..16 candidate spans')
    image = load_firmware_image(firmware, max_file_bytes=2_000_000,
                                max_span_bytes=256 * 1024, max_populated_bytes=256 * 1024)
    positions = []
    seen = set()
    for candidate in candidates:
        name, entry, size = candidate['label'], candidate['entry_byte'], candidate['size']
        sites = candidate['possible_direct_call_byte_addresses']
        if (not isinstance(name, str) or not name or type(entry) is not int or
                type(size) is not int or entry % 2 or not 32 <= size <= 512 or
                not isinstance(sites, list) or len(sites) > 16 or
                any(type(pc) is not int or pc < 0 or pc % 2 for pc in sites) or
                len(set(sites)) != len(sites) or name in seen):
            raise ValueError('Invalid candidate name, span or direct-call sites')
        seen.add(name)
        if not image.byte_map or any(entry + offset not in image.byte_map for offset in range(size)):
            raise ValueError(f'{name}: missing HEX bytes at proposed Flash span')
        found = possible_direct_call_sites(image, entry)
        if found['possible_direct_call_sites_truncated'] or found['possible_direct_call_byte_addresses'] != sites:
            raise ValueError(f'{name}: direct-call encodings differ from pinned reference control')
        positions.append((entry, name + ':candidate-entry'))
        positions.extend((pc, name + ':possible-direct-call') for pc in sites)
    if len(positions) > 16 or len({pc for pc, _ in positions}) != len(positions):
        raise ValueError('PC watch points must be unique and bounded to 16')
    return {'reference_hex_sha256': actual,
            'watch_flash_byte_addresses': sorted(pc for pc, _ in positions),
            'labels': {str(pc): label for pc, label in positions},
            'scope': 'Pinned HEX-only candidate positions; no ELF access to target, execution, library ownership, call stack or firmware equivalence'}
