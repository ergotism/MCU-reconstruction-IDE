"""Bounded, fail-closed inventory of independently generated AVR/SimulIDE evidence.

The registry describes *questions*, not accepted equivalence assertions. A JSON
file existing is only a measurement; its own status must still be inspected.
Original observations remain in the CI artifact. This index records hashes,
paths and limited top-level status fields without copying massive traces.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

# Every path is relative to one CI RUNNER_TEMP (or an equivalent evidence root).
# Missing inputs are explicit, never silently converted into zero mismatches.
HYPOTHESES = {
    'asm_roundtrip': ('asm-roundtrip/summary.json',),
    'candidate_build_identity': ('current-candidate/attestation.json',),
    'virtual_register_sharing': ('current-candidate/diagnostic.json',),
    'static_flag_liveness': ('current-candidate/diagnostic.json',),
    'uart_response_boundaries': ('info-speed-terminal-draft/summary.json',),
    'rx_isr_overlap_not_all_latency': ('info-speed-terminal-draft/rx-irq-window.json',
                                       'g26-terminal-draft/rx-irq-window.json'),
    'active_gpio_and_uart': ('g26-terminal-draft/summary.json',),
    'same_hex_determinism': ('candidate-repeatability/summary.json',
                             'candidate-repeatability/active-g26.json'),
    'dead_flag_variant': ('dead-sreg-trial/summary.json',),
    'return_pop_variant': ('return-pop-o2-g26/summary.json',),
    'flash_startup_copy': ('flash-scale/analysis.json', 'combined-startup/experiment.json'),
    'sram_fastpath': ('mem-fastpath/experiment.json',),
    'copy_store_and_irq': ('copy-store/experiment.json',
                           'ir-copy-irq/copy-store/experiment.json'),
    'flash_inline_order': ('flash-inline/experiment.json', 'flash-order/experiment.json'),
    'independent_uart_fixtures': ('ir-uart/diagnostic/diagnostic.json',
                                   'ir-rx-irq/diagnostic/diagnostic.json'),
    'arduino_line_parser': ('arduino-uart/diagnostic/diagnostic.json',
                             'arduino-poll/diagnostic/diagnostic.json'),
    'gpio_axis_and_error_path': ('g26-both-axes/summary.json',
                                  'g26-invalid/summary.json'),
    'pc_coverage_not_cost': ('terminal-gpio-contract/pc-slices/summary.json',
                             'uart-command-pc/deep/summary.json',
                             'uart-command-pc/deep/cycle-delta-audit.json',
                             'uart-command-pc/full/summary.json',
                             'uart-command-pc/full/source-summary.json',
                             'uart-command-pc/full/helper-entry-pcs.json',
                             'uart-command-pc/full/helper-branch-selection.json',
                             'uart-command-pc/full/branch-replay/summary.json',
                             'mem-read-o2-trial/summary.json',
                             'mem-read-o2-trial/active-gpio/summary.json'),
}


def collect(root: Path, *, revision: str, runner_revision: str) -> dict:
    result = {'schema': 'avr-hypothesis-evidence-v1', 'revision': revision,
              'runner_revision': runner_revision, 'equivalence_proven': False,
              'scope': 'diagnostic inventory; measurements are not hypothesis proofs',
              'hypotheses': {}}
    for name, paths in HYPOTHESES.items():
        sources = []
        for relative in paths:
            p = root / relative
            item = {'path': relative, 'state': 'not_verified'}
            if p.is_file():
                try:
                    data = p.read_bytes()
                    obj = json.loads(data)
                    if not isinstance(obj, dict):
                        raise ValueError('expected JSON object')
                    item.update(state=('not_verified' if obj.get('status') in
                                       ('not_verified', 'blocked', 'analysis_error', 'compile_failed')
                                       else 'recorded'),
                                sha256=hashlib.sha256(data).hexdigest(),
                                bytes=len(data),
                                fields={k: obj[k] for k in ('status', 'equivalence_proven',
                                                            'original_sha256', 'candidate_sha256',
                                                            'mismatch_count', 'reason')
                                        if k in obj and isinstance(obj[k], (str, bool, int, float, type(None)))})
                except (OSError, ValueError, UnicodeError) as exc:
                    item['reason'] = f'{type(exc).__name__}: {exc}'[:200]
            sources.append(item)
        result['hypotheses'][name] = {
            'state': 'recorded' if all(s['state'] == 'recorded' for s in sources) else 'not_verified',
            'sources': sources, 'conclusion': 'not_inferred'}
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--runner-revision', required=True)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    report = collect(args.root, revision=args.revision, runner_revision=args.runner_revision)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    print(json.dumps({'recorded': [k for k, v in report['hypotheses'].items()
                                   if v['state'] == 'recorded'],
                      'not_verified': [k for k, v in report['hypotheses'].items()
                                       if v['state'] != 'recorded'],
                      'equivalence_proven': False}))


if __name__ == '__main__':
    main()
