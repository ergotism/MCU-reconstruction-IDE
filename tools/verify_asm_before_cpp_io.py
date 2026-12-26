"""Diagnose whether an AVR ASM round trip can already explain an I/O mismatch.

Exact *loaded image* equality removes the need for an ASM-vs-original I/O
comparison on this fixture; it does not prove the C++ candidate equivalent.
When the image differs, run the same already-attested UART/GPIO scenarios as a
separate negative control. A missing scenario/runner is NOT_VERIFIED.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.backends.avr_backend import AVRBackend


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(original: Path, output: Path, *, mcu: str) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    report = {'status': 'not_verified', 'equivalence_proven': False, 'mcu': mcu,
              'original_sha256': _sha(original), 'asm_vs_original_io': 'not_verified',
              'cpp_vs_original_io': 'not_verified'}
    try:
        result = AVRBackend().round_trip_verify(original, output / 'roundtrip.asm',
                                                 output / 'roundtrip.hex', mcu_type=mcu)
        report['roundtrip_stage'] = result.get('stage', 'complete' if result.get('success') else 'unknown')
        if not result.get('success'):
            report['reason'] = str(result.get('error', 'unknown roundtrip failure'))[:500]
        else:
            verification = result['verification']
            exact = bool(verification['is_exact_match'])
            report.update(status='exact_loaded_image' if exact else 'different_loaded_image',
                          image_bit_exact=exact,
                          original_image_sha256=verification.get('sha256_original'),
                          reassembled_image_sha256=verification.get('sha256_reassembled'),
                          reassembled_hex_sha256=_sha(output / 'roundtrip.hex'),
                          asm_source_sha256=_sha(output / 'roundtrip.asm'),
                          bit_match_percent=verification.get('match_percent_bits'),
                          mismatches=verification.get('mismatches', [])[:8],
                          asm_vs_original_io='redundant_exact_image' if exact else 'not_verified')
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        report['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    (output / 'summary.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    return report


def observe_existing(original: Path, output: Path, *, mcu: str, circ_id: str, runner: Path,
                     circuit: Path, scenarios: dict[str, Path], timeout_s: int = 120) -> dict:
    """Only run I/O on a DIFFERENT, attested reassembly; never reuse stale HEX."""
    summary = output / 'summary.json'
    if not summary.is_file():
        return {'status': 'not_verified', 'reason': 'roundtrip summary missing'}
    report = json.loads(summary.read_text())
    if report['status'] != 'different_loaded_image':
        return report
    rebuilt = output / 'roundtrip.hex'
    if (report['original_sha256'] != _sha(original) or
            report['reassembled_hex_sha256'] != _sha(rebuilt)):
        raise ValueError('ASM or original HEX changed since binary round trip')
    from tools.compare_simulide_pair import compare
    observations = {}
    for name, scenario in scenarios.items():
        if not scenario.is_file():
            observations[name] = {'status': 'not_verified', 'reason': 'scenario missing'}
        else:
            observations[name] = compare(runner, circuit, circ_id, mcu,
                                         original, rebuilt, scenario, output / ('io-' + name),
                                         timeout_s=timeout_s)
    report['io_observations'] = observations
    if observations and all(o['status'] != 'not_verified' for o in observations.values()):
        report['asm_vs_original_io'] = 'observations_recorded_not_equivalence'
    summary.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--mcu', required=True)
    parser.add_argument('--circ-id')
    parser.add_argument('--runner', type=Path)
    parser.add_argument('--circuit', type=Path)
    parser.add_argument('--scenario', action='append', default=[], help='name=path, used only when ASM differs')
    parser.add_argument('--observe-existing', action='store_true')
    args = parser.parse_args()
    if args.observe_existing:
        if not args.runner or not args.circuit or not args.circ_id:
            parser.error('--observe-existing requires --runner, --circuit and --circ-id')
        scenarios = dict(pair.split('=', 1) for pair in args.scenario)
        report = observe_existing(args.original, args.output, mcu=args.mcu,
                                  circ_id=args.circ_id, runner=args.runner, circuit=args.circuit,
                                  scenarios={k: Path(v) for k, v in scenarios.items()})
    else:
        report = verify(args.original, args.output, mcu=args.mcu)
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == '__main__':
    main()
