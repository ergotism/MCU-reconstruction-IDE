"""Compare *observed* pre-RXEN0 PC attribution without inventing call stacks.

Counts are sampled AVR instruction hits, not C++ function execution time.
DWARF lines and nearest symbols do not establish a causal hotspot. Missing
identity, coverage or a debug Flash mismatch is NOT_VERIFIED.
"""
from __future__ import annotations

import json
from pathlib import Path


def compare_attributions(product: dict, variant: dict) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    for name, item in (('product', product), ('variant', variant)):
        if (item.get('status') != 'attributed' or item.get('debug_flash_identical') is not True or
                not item.get('candidate_sha256') or
                type(item.get('observed_steps')) is not int or item['observed_steps'] <= 0 or
                type(item.get('ranked_pc_steps')) is not int or
                not 0 < item['ranked_pc_steps'] <= item['observed_steps'] or
                type(item.get('mapped_cpp_steps')) is not int or
                type(item.get('unmapped_steps')) is not int or
                item['mapped_cpp_steps'] + item['unmapped_steps'] != item['ranked_pc_steps'] or
                type(item.get('exact_ir_comment_steps')) is not int or
                not 0 <= item['exact_ir_comment_steps'] <= item['mapped_cpp_steps']):
            result['reason'] = f'{name} PC/DWARF/Flash attestation unavailable or incomplete'
            return result
    if product['candidate_sha256'] == variant['candidate_sha256']:
        result['reason'] = 'Two distinct candidate HEX images required'
        return result
    try:
        counts = []
        for item in (product, variant):
            top = item['top_ir_addresses']
            if not isinstance(top, list) or len(top) > 20:
                raise ValueError('Unbounded or missing exact IR list')
            series = {}
            for address, hits in top:
                if (not isinstance(address, str) or not address or address in series or
                        type(hits) is not int or not 0 < hits <= item['exact_ir_comment_steps']):
                    raise ValueError('Malformed exact IR counts')
                series[address] = hits
            if sum(series.values()) > item['exact_ir_comment_steps']:
                raise ValueError('Top IR counts exceed mapped exact IR hits')
            counts.append(series)
        overlap = sorted(set(counts[0]) & set(counts[1]))
        result.update(status='diagnostic_only',
                      product_sha256=product['candidate_sha256'],
                      variant_sha256=variant['candidate_sha256'],
                      product_steps=product['observed_steps'], variant_steps=variant['observed_steps'],
                      step_delta=variant['observed_steps'] - product['observed_steps'],
                      coverage={label: {key: item[key] for key in (
                          'ranked_pc_steps', 'mapped_cpp_steps', 'exact_ir_comment_steps', 'unmapped_steps')}
                                for label, item in (('product', product), ('variant', variant))},
                      top_ir={label: item['top_ir_addresses'] for label, item in
                              (('product', product), ('variant', variant))},
                      shared_top20_exact_ir=[{'ir_address': a, 'product_hits': counts[0][a],
                                              'variant_hits': counts[1][a]}
                                             for a in overlap],
                      scope='Top-20 exact IR-comment lines only, if mapped by byte-identical DWARF. '
                            'No sampled-PC count is a measured C++ line time, call stack, or proof '
                            'of why RXEN0 changed; unmatched addresses are not zero.')
    except (KeyError, TypeError, ValueError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def write_comparison(product: dict, variant: dict, output: Path) -> dict:
    result = compare_attributions(product, variant)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    return result
