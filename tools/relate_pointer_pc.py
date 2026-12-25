"""Join exact, Flash-attested DWARF/IR line associations to pointer writer sites.

This does not identify a runtime pointer value, a call stack, a memory address
or time spent in any source line. Unmatched top PCs are not zero executions.
"""
from __future__ import annotations

import json
import re
from pathlib import Path


def relate_pointer_pcs(attribution: dict, candidate: dict, product: dict) -> dict:
    report = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        digest = attribution['candidate_sha256']
        top = attribution['top_ir_addresses']
        sites = candidate['pointer_sites']
        if (attribution['status'] != 'attributed' or
                attribution['debug_flash_identical'] is not True or
                not isinstance(digest, str) or len(digest) != 64 or
                digest != candidate['candidate_sha256'] or
                digest != product['candidate_sha256'] or
                not candidate['original_sha256'] or
                candidate['original_sha256'] != product['input_sha256'] or
                not isinstance(top, list) or not top or len(top) > 20 or
                not isinstance(sites, list) or
                type(attribution['observed_steps']) is not int or
                type(attribution['exact_ir_comment_steps']) is not int or
                type(attribution['ranked_pc_steps']) is not int or
                type(attribution['mapped_cpp_steps']) is not int or
                type(attribution['unmapped_steps']) is not int or
                not 0 < attribution['ranked_pc_steps'] <= attribution['observed_steps'] or
                attribution['mapped_cpp_steps'] + attribution['unmapped_steps'] != attribution['ranked_pc_steps'] or
                not 0 <= attribution['exact_ir_comment_steps'] <= attribution['mapped_cpp_steps']):
            raise ValueError('Flash-attested PC attribution and two identical compiled HEX images required')
        mapped: dict[str, list[dict]] = {}
        for site in sites:
            pc = site['pc']
            if (not isinstance(pc, str) or not re.fullmatch(r'0x[0-9A-F]{4,6}', pc) or
                    not isinstance(site.get('register_writers'), dict)):
                raise ValueError('Malformed pointer provenance inventory')
            mapped.setdefault(pc[2:].upper(), []).append(site)
        associated = []
        seen = set()
        for address, hits in top:
            if (not isinstance(address, str) or not re.fullmatch(r'[0-9A-F]{4,6}', address) or address in seen or
                    type(hits) is not int or not 0 < hits <= attribution['exact_ir_comment_steps']):
                raise ValueError('Malformed exact IR-comment PC ranking')
            seen.add(address)
            if address in mapped:
                associated.append({'ir_address': address, 'dwarf_associated_pc_hits': hits,
                                   'possible_writer_sites': mapped[address]})
        if sum(hits for _, hits in top) > attribution['exact_ir_comment_steps']:
            raise ValueError('Top IR ranking exceeds exact-comment mapped coverage')
        report.update(status='diagnostic_only', compiled_hex_sha256=digest,
                      bounded_top_ir_count=len(top), top_ir_pointer_associations=associated,
                      associated_ranked_steps=sum(x['dwarf_associated_pc_hits'] for x in associated),
                      exact_ir_comment_steps=attribution['exact_ir_comment_steps'],
                      ranked_pc_steps=attribution['ranked_pc_steps'],
                      scope='Top-20 IR-comment lines only, via identical Flash and DWARF. '
                            'Possible register writers are CFG sites, NOT execution paths or values; '
                            'PC hits are instruction counts, not source-line time or proof of memory I/O.')
    except (KeyError, TypeError, ValueError) as exc:
        report['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return report


def write_relation(attribution: dict, candidate: dict, product: dict, output: Path) -> dict:
    result = relate_pointer_pcs(attribution, candidate, product)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    return result
