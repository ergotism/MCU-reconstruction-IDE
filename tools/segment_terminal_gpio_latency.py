"""Attested UART decoder/UDR-read/GPIO boundaries for selected terminal commands.

The UDR read can occur inside an ISR before an Arduino software buffer is
consumed. These are boundaries, NOT execution costs of String, the parser,
ISR, or a reconstructed source statement.
"""
from __future__ import annotations

import json
from pathlib import Path

from core.emulator.simulide_automation import validate_uart_rx_trace
from core.emulator.simulide_controller import SimulIDEError
from tools.diagnose_external_windows import diagnose


def segment(measured: dict, report: dict, assessment: dict) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        provenance = diagnose(measured, report)
        if (provenance['status'] != 'diagnostic_only' or
                assessment['status'] != 'diagnostic_only' or
                assessment['equivalence_proven'] is not False or
                assessment['original_sha256'] != provenance['original_sha256'] or
                assessment['candidate_sha256'] != provenance['candidate_sha256'] or
                assessment['circuit_sha256'] != provenance['circuit_sha256'] or
                assessment['vcd_sha256'] != provenance['vcd_sha256'] or
                assessment['signal'] not in provenance['channels']):
            raise ValueError('Selected VCD, HEX, circuit or GPIO assessment not attested')
        inputs = measured['schedule']['serial']['inputs']
        offsets = []
        n = 0
        for item in inputs:
            n += len(item['text'].encode('ascii'))
            offsets.append(n - 1)
        selected = {}
        for index, side in enumerate(('original', 'reconstructed')):
            reply = report['runs'][index]['response']
            trace = validate_uart_rx_trace(reply, measured['schedule']['duration_s'])
            if (trace != report[f'uart_rx_{side}'] or trace['truncated'] or
                    trace['overrun_count'] or not measured['sides'][side]['input_at_decoder']):
                raise ValueError(f'{side}: incomplete or unattested UART decoder/UDR history')
            expected = b''.join(item['text'].encode('ascii') for item in inputs)
            decoded = [e for e in trace['events'] if e['module'].endswith('USART0Rx')
                       and e['event'] == 'decoded']
            reads = [e for e in trace['events'] if e['module'].endswith('USART0Rx')
                     and e['event'] == 'read']
            if (bytes(e['byte'] for e in decoded) != expected or
                    bytes(e['byte'] for e in reads) != expected or
                    len(assessment['sides'][side]['transitions']) != len(inputs)):
                raise ValueError(f'{side}: cannot assign terminal bytes to complete ordered RX history')
            spans = []
            for command, offset, gpio in zip(inputs, offsets,
                                             assessment['sides'][side]['transitions']):
                input_ps = round(command['time_s'] * 1e12)
                decoded_ps, read_ps = decoded[offset]['time_ps'], reads[offset]['time_ps']
                edge_s = gpio['first_edge_s']
                if (not gpio['observed'] or edge_s is None or
                        not input_ps <= decoded_ps <= read_ps <= round(edge_s * 1e12) + 1):
                    raise ValueError(f'{side}: decoder, UDR read and GPIO boundary ordering unclear')
                spans.append({'input_s': command['time_s'],
                              'last_decoded_s': decoded_ps * 1e-12,
                              'last_hardware_udr_read_s': read_ps * 1e-12,
                              'gpio_edge_s': edge_s,
                              'input_to_decoder_s': (decoded_ps - input_ps) * 1e-12,
                              'decoder_to_udr_read_s': (read_ps - decoded_ps) * 1e-12,
                              'udr_read_to_gpio_s': edge_s - read_ps * 1e-12})
            selected[side] = spans
        deltas = [{key: right[key] - left[key] for key in
                   ('last_decoded_s', 'last_hardware_udr_read_s', 'gpio_edge_s',
                    'input_to_decoder_s', 'decoder_to_udr_read_s', 'udr_read_to_gpio_s')}
                  for left, right in zip(selected['original'], selected['reconstructed'])]
        result.update(status='diagnostic_only', sides=selected, candidate_minus_original=deltas,
                      original_sha256=provenance['original_sha256'],
                      candidate_sha256=provenance['candidate_sha256'],
                      vcd_sha256=provenance['vcd_sha256'],
                      scope='USART decoder and CPU UDR read are hardware-side observations. '
                            'UDR read in ISR is NOT application parser consumption. '
                            'Observed intervals are not individual instruction or String costs.')
    except (KeyError, ValueError, TypeError, IndexError, SimulIDEError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def write_segmentation(measured: dict, report: dict, assessment: dict, path: Path) -> dict:
    result = segment(measured, report, assessment)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return result
