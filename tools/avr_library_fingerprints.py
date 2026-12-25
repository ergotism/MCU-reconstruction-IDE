"""Conservative ELF-trained, HEX-only exact Flash-span fingerprint pilot.

ELF symbols are ground truth ONLY for known test builds. A hit in a separate
HEX is byte identity at an address, not proof of library ownership, execution,
source function, call path, timing, or firmware equivalence. Relocation,
link-time optimization, inlining and data can all invalidate the inference.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path

from core.hex_utils import load_firmware_image

_NM = re.compile(r'^([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([tTwW])\s+(.+)$')
_DISASM_CALL = re.compile(r'^\s*([0-9a-fA-F]+):\s+(call|rcall)\b', re.I)
_MAX_FLASH = 256 * 1024


def parse_text_symbols(output: str) -> dict[str, tuple[int, int]]:
    """Use explicit ELF symbol sizes, never guess function ends from neighbors."""
    symbols: dict[str, tuple[int, int]] = {}
    duplicates: set[str] = set()
    for line in output.splitlines():
        match = _NM.fullmatch(line.strip())
        if not match:
            continue
        start, size = int(match[1], 16), int(match[2], 16)
        name = match[4]
        if name in symbols:
            duplicates.add(name)
        elif start % 2 == 0 and 32 <= size <= 512 and start + size <= _MAX_FLASH:
            symbols[name] = (start, size)
    for name in duplicates:
        symbols.pop(name, None)
    return symbols


def parse_elf_disassembled_calls(output: str) -> set[int]:
    """AVR objdump -d --no-show-raw-insn: known ELF section call boundaries only."""
    return {int(match[1], 16) for line in output.splitlines()
            if (match := _DISASM_CALL.match(line))}


def _bytes(image, start: int, size: int) -> bytes | None:
    data = image.byte_map
    if data is None:
        return None
    try:
        return bytes(data[start + n] for n in range(size))
    except KeyError:
        return None


def _positions(image, needle: bytes) -> list[int]:
    if image.byte_map is None:
        return []
    positions = []
    # Search populated even Flash addresses only; never fill HEX holes with FF.
    for start in range(0, _MAX_FLASH - len(needle) + 1, 2):
        if image.byte_map.get(start) == needle[0] and _bytes(image, start, len(needle)) == needle:
            positions.append(start)
            if len(positions) > 2:
                break  # ambiguous; do not claim a unique code location
    return positions


def possible_direct_call_sites(image, target_byte_address: int) -> dict:
    """Scan HEX words for CALL/RCALL *encodings* to an exact byte address.

    This scans all populated Flash, including data and unreachable instructions.
    An encoding is not an executed instruction, a call graph, or proof of a call.
    ICALL/EICALL and calls to a wrapper are deliberately not inferred.
    """
    data = image.byte_map or {}
    if target_byte_address % 2 or not 0 <= target_byte_address < _MAX_FLASH:
        raise ValueError('Direct AVR call target must be an even Flash byte address')
    target_word = target_byte_address // 2
    sites = []
    limit = 64
    for pc in sorted(addr for addr in data if addr % 2 == 0):
        low, high = data.get(pc), data.get(pc + 1)
        if low is None or high is None:
            continue
        opcode = low | (high << 8)
        if opcode & 0xF000 == 0xD000:  # RCALL: signed 12-bit word displacement
            displacement = opcode & 0xFFF
            if displacement & 0x800:
                displacement -= 0x1000
            hit = pc // 2 + 1 + displacement == target_word
        elif opcode & 0xFE0E == 0x940E:  # CALL: 22-bit word address in two words
            next_low, next_high = data.get(pc + 2), data.get(pc + 3)
            if next_low is None or next_high is None:
                continue
            address = ((opcode & 0x1F0) << 13) | ((opcode & 1) << 16) | next_low | (next_high << 8)
            hit = address == target_word
        else:
            continue
        if hit:
            sites.append(pc)
            if len(sites) > limit:
                break
    return {'possible_direct_call_byte_addresses': sites[:limit],
            'possible_direct_call_sites_truncated': len(sites) > limit}


def _sample(spec: dict) -> dict:
    label, elf, path = spec['label'], Path(spec['elf']), Path(spec['hex'])
    if not label or not elf.is_file() or path.suffix.lower() != '.hex':
        raise ValueError('Label, compiled ELF and Intel HEX required for each training sample')
    image = load_firmware_image(path, max_file_bytes=2_000_000,
                                max_span_bytes=_MAX_FLASH, max_populated_bytes=_MAX_FLASH)
    if not image.byte_map or image.segments[0][0] < 0 or image.segments[-1][1] > _MAX_FLASH:
        raise ValueError('Selected AVR Flash sample missing or outside bounded Mega space')
    # Labels from a debug ELF are admissible only if its *whole* loaded Flash
    # matches the provided Intel HEX. A matching basename is not provenance.
    with tempfile.TemporaryDirectory() as folder:
        extracted = Path(folder) / 'elf-flash.hex'
        subprocess.run(['avr-objcopy', '-O', 'ihex', '-R', '.eeprom', str(elf), str(extracted)],
                       capture_output=True, check=True, timeout=20)
        attested = load_firmware_image(extracted, max_file_bytes=2_000_000,
                                       max_span_bytes=_MAX_FLASH, max_populated_bytes=_MAX_FLASH)
        if attested.byte_map != image.byte_map:
            raise ValueError(f'{label}: ELF program Flash differs from input Intel HEX')
    output = subprocess.run(['avr-nm', '-S', '-n', '--defined-only', '--demangle', str(elf)],
                            capture_output=True, text=True, check=True, timeout=20)
    if len(output.stdout) > 2_000_000:
        raise ValueError('Unbounded AVR ELF symbol table')
    disassembly = subprocess.run(['avr-objdump', '-d', '--no-show-raw-insn', str(elf)],
                                 capture_output=True, text=True, check=True, timeout=20)
    if len(disassembly.stdout) > 8_000_000:
        raise ValueError('Unbounded AVR ELF disassembly')
    return {'label': label, 'image': image, 'symbols': parse_text_symbols(output.stdout),
            'elf_disassembled_calls': parse_elf_disassembled_calls(disassembly.stdout),
            'hex_sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
            'elf_sha256': hashlib.sha256(elf.read_bytes()).hexdigest()}


def train_and_check(training: list[dict], holdouts: list[dict], *,
                    prefixes: list[str] | None = None,
                    targets: list[dict] | None = None,
                    controls: list[dict] | None = None) -> dict:
    """Require two distinct known builds; validate matches on unseen build(s)."""
    if (len(training) < 2 or not holdouts or
            len(training) + len(holdouts) + len(controls or []) > 12):
        raise ValueError('Two training builds and a separate holdout required (12 total max)')
    samples = [_sample(s) for s in [*training, *holdouts, *(controls or [])]]
    if (len({s['label'] for s in samples}) != len(samples) or
            len({s['hex_sha256'] for s in samples}) != len(samples)):
        raise ValueError('Training and held-out HEX must be distinct isolated builds')
    if prefixes is not None and (not isinstance(prefixes, list) or
                                 any(not isinstance(x, str) or not x for x in prefixes)):
        raise ValueError('Explicit symbol prefixes must be nonempty strings')
    train, test = samples[:len(training)], samples[len(training):len(training) + len(holdouts)]
    control_samples = samples[len(training) + len(holdouts):]
    names = set.intersection(*(set(s['symbols']) for s in train))
    catalog = []
    for name in sorted(names):
        if prefixes is not None and not any(name.startswith(p) for p in prefixes):
            continue
        parts = [_bytes(s['image'], *s['symbols'][name]) for s in train]
        if any(part is None for part in parts) or len(set(parts)) != 1:
            continue
        pattern = parts[0]
        if any(_positions(s['image'], pattern) != [s['symbols'][name][0]] for s in train):
            continue
        catalog.append((name, pattern))
    # Multiple ELF names can alias the same code. Refuse to assign ownership.
    by_bytes = defaultdict(list)
    for name, pattern in catalog:
        by_bytes[pattern].append(name)
    catalog = [(name, pattern) for name, pattern in catalog if len(by_bytes[pattern]) == 1]
    def check(sample: dict, name: str, pattern: bytes) -> dict:
        found = _positions(sample['image'], pattern)
        known = sample['symbols'].get(name)
        exact_known = (known is not None and
                       _bytes(sample['image'], *known) == pattern and found == [known[0]])
        direct = (possible_direct_call_sites(sample['image'], found[0])
                  if len(found) == 1 else None)
        elf_confirmed_sites = ([pc for pc in direct['possible_direct_call_byte_addresses']
                                if pc in sample['elf_disassembled_calls']]
                               if direct is not None else [])
        return {'symbol': name, 'training_bytes_sha256': hashlib.sha256(pattern).hexdigest(),
                'size': len(pattern), 'sample': sample['label'],
                'matches_at_byte_addresses': found,
                'possible_direct_calls': direct,
                'known_elf_disassembled_call_byte_addresses': elf_confirmed_sites,
                'elf_exact_symbol_agrees': exact_known,
                'classification': ('elf_confirmed_exact' if exact_known else
                                   'unattributed_hex_hit' if found else 'not_found'),
                'scope': 'Known-build ELF used for validation only; HEX hit alone is not ownership proof'}
    checks = [check(sample, name, pattern) for name, pattern in catalog for sample in test]
    control_checks = [check(sample, name, pattern) for name, pattern in catalog
                      for sample in control_samples]
    validated = {name for name, _ in catalog
                 if any(c['symbol'] == name and c['classification'] == 'elf_confirmed_exact'
                        for c in checks)
                 and not any(c['symbol'] == name and c['classification'] == 'unattributed_hex_hit'
                             for c in [*checks, *control_checks])}
    # The export is deliberately bound to this training set and its holdout;
    # do not interpret it as a toolchain-independent library database.
    export = [{'training_elf_symbol': name, 'code_hex': pattern.hex(),
               'size': len(pattern),
               'training_hex_sha256': [sample['hex_sha256'] for sample in train],
               'verified_holdouts': [c['sample'] for c in checks
                                     if c['symbol'] == name and
                                     c['classification'] == 'elf_confirmed_exact']}
              for name, pattern in catalog if name in validated]
    target_results = []
    if targets is not None:
        if not isinstance(targets, list) or len(targets) > 4:
            raise ValueError('At most four HEX-only targets allowed')
        for spec in targets:
            path = Path(spec['hex'])
            label = spec['label']
            if not label or path.suffix.lower() != '.hex' or label in {s['label'] for s in samples}:
                raise ValueError('Separate labeled Intel HEX-only target required')
            image = load_firmware_image(path, max_file_bytes=2_000_000,
                                        max_span_bytes=_MAX_FLASH, max_populated_bytes=_MAX_FLASH)
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            if (not image.byte_map or image.segments[-1][1] > _MAX_FLASH or
                    digest in {s['hex_sha256'] for s in samples}):
                raise ValueError('Target must be a distinct bounded Intel HEX')
            target_results.append({'label': label, 'hex_sha256': digest,
                                   'patterns': [
                                       {'training_elf_symbol': name, 'size': len(pattern),
                                        'matches_at_byte_addresses': found,
                                        'possible_direct_calls': (possible_direct_call_sites(image, found[0])
                                                                  if len(found) == 1 else None),
                                        'classification': ('exact_byte_candidate_not_proof' if len(found) == 1
                                                           else 'ambiguous' if found else 'not_found')}
                                       for name, pattern in catalog if name in validated
                                       for found in [_positions(image, pattern)]]})
    return {'status': 'diagnostic_only', 'equivalence_proven': False,
            'samples': [{k: s[k] for k in ('label', 'hex_sha256', 'elf_sha256')}
                        for s in samples],
            'training_count': len(train), 'holdout_count': len(test),
            'control_count': len(control_samples),
            'exact_multi_build_patterns': len(catalog), 'heldout_elf_validated_patterns': len(validated),
            'validated_fingerprints': export, 'holdout_checks': checks,
            'control_checks': control_checks,
            'hex_only_targets': target_results,
            'scope': 'Exact pinned-build Flash bytes and ELF-grounded names only. '
                     'No address-independent matching, library attribution from HEX alone, '
                     'execution coverage, variable/heap identification or firmware equivalence.'}


def write_report(manifest: Path, output: Path) -> dict:
    payload = json.loads(manifest.read_text(encoding='utf-8'))
    report = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        report = train_and_check(payload['training'], payload['holdouts'],
                                 prefixes=payload.get('symbol_prefixes'),
                                 targets=payload.get('hex_only_targets'),
                                 controls=payload.get('controls'))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        report['reason'] = f'{type(exc).__name__}: {exc}'[:700]
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return report
