"""Relate image-specific selected PC samples to UART/GPIO boundaries.

Signed temporal distances do not establish a call, command causality, parser
cost, or the timing of an equivalent function in a different HEX.
"""
from __future__ import annotations

import json
from pathlib import Path

from core.emulator.simulide_automation import validate_flash_pc_watch
from core.emulator.simulide_controller import SimulIDEError


def relate_watch(selection: dict, measured: dict, report: dict, boundaries: dict) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        schedule = measured['schedule']
        inputs = schedule['serial']['inputs']
        digest = selection['reference_hex_sha256']
        if (boundaries['status'] != 'diagnostic_only' or
                boundaries['equivalence_proven'] is not False or
                boundaries['original_sha256'] != digest or
                measured['original_sha256'] != digest or
                report['runs'][0]['request']['firmware_sha256'] != digest or
                len(boundaries['sides']['original']) != len(inputs) or
                len(inputs) < 1):
            raise ValueError('HEX identity or selected UART/GPIO boundaries not attested')
        addresses = selection['watch_flash_byte_addresses']
        watch = validate_flash_pc_watch(report['runs'][0]['response'], addresses,
                                        schedule['duration_s'], inputs)
        rows = []
        for entry in watch['windows']:
            address = entry['byte_address']
            for index, boundary in enumerate(boundaries['sides']['original']):
                window = entry['windows'][index + 1]
                first = window['first_time_ps']
                if first is not None:
                    decoder = round(boundary['last_decoded_s'] * 1e12)
                    udr = round(boundary['last_hardware_udr_read_s'] * 1e12)
                    edge = round(boundary['gpio_edge_s'] * 1e12)
                    offsets = {'first_pc_minus_last_decoded_ps': first - decoder,
                               'first_pc_minus_udr_read_ps': first - udr,
                               'gpio_edge_minus_first_pc_ps': edge - first}
                else:
                    offsets = None
                rows.append({'byte_address': address, 'label': selection['labels'][str(address)],
                             'command_index': index, 'steps_in_window': window['steps'],
                             'first_pc_ps': first, 'signed_offsets': offsets})
        result.update(status='diagnostic_only', original_sha256=digest,
                      reference_only=True, rows=rows,
                      scope='First selected PC sample and selected UART/GPIO boundaries in the SAME reference HEX and run. '
                            'Signed distances include serial transmission and unrelated work; no command causality, '
                            'source/function cost, second-HEX code identity or firmware equivalence.')
    except (KeyError, TypeError, IndexError, ValueError, SimulIDEError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def write_relation(selection: dict, measured: dict, report: dict,
                   boundaries: dict, path: Path) -> dict:
    result = relate_watch(selection, measured, report, boundaries)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return result
