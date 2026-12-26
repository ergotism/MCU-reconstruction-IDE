"""Attested RX-decode -> UDR-read -> TX-register-write -> terminal-byte boundaries.

This is a *selected, ordered-byte* observation. UDR read is not parser
consumption and neither TX write nor terminal byte proves RX causality.
Require complete traces and a full, non-trimmed TX capture; never infer a
per-command delay from a truncated or differently ordered stream.
"""
from __future__ import annotations

import json
from pathlib import Path


def segment_uart_path(measured: dict, report: dict, windows: dict) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        plan = measured['schedule']
        commands = plan['serial']['inputs']
        rows = windows['rows']
        if (measured['status'] not in ('mismatch', 'observations_match') or
                measured['equivalence_proven'] is not False or
                report['equivalence_proven'] is not False or
                windows['equivalence_proven'] is not False or
                windows['status'] != 'diagnostic_only' or
                measured['runner_sha256'] != report['runner_binary_sha256'] or
                measured['circuit_sha256'] != report['circuit_source_sha256'] or
                measured['original_sha256'] == measured['candidate_sha256'] or
                measured['mismatch_count'] != report['mismatch_count'] or
                plan != {k: report['scenario'][k] for k in
                         ('duration_s', 'tolerance_s', 'channels', 'inputs', 'serial')} or
                plan['serial']['capture_from_s'] != 0 or
                len(rows) != len(commands) or not rows):
            raise ValueError('Bounded two-HEX schedule, full TX capture and response windows required')
        expected = b''.join(x['text'].encode('ascii') for x in commands)
        offsets = []
        count = 0
        for command in commands:
            count += len(command['text'].encode('ascii'))
            offsets.append(count - 1)
        by_side = {}
        for side, run in zip(('original', 'reconstructed'), report['runs']):
            rx = report[f'uart_rx_{side}']
            tx = report[f'uart_tx_write_{side}']
            raw = bytes.fromhex(report[f'serial_{side}_hex'])
            times = report[f'serial_{side}_time_ps']
            packed = bytes.fromhex(run['response']['serial_tx_time_ps_le64_hex'])
            decoded_times = [int.from_bytes(packed[i:i + 8], 'little')
                             for i in range(0, len(packed), 8)]
            expected_hash = measured['original_sha256' if side == 'original'
                                     else 'candidate_sha256']
            if (run['response']['uart_rx_trace'] != rx or
                    run['response']['uart_tx_write_trace'] != tx or
                    run['request']['firmware_sha256'] != expected_hash or
                    run['response']['firmware_sha256'] != expected_hash or
                    run['response']['serial_tx_hex'] != raw.hex() or
                    len(packed) != 8 * len(raw) or decoded_times != times or
                    measured['sides'][side]['input_at_decoder'] is not True or
                    rx['truncated'] or rx['overrun_count'] or tx['truncated'] or
                    tx['count'] != len(tx['events']) or len(times) != len(raw)):
                raise ValueError(f'{side}: missing, partial or different attested RX/TX histories')
            decoded = [e for e in rx['events'] if e['module'].endswith('USART0Rx') and e['event'] == 'decoded']
            reads = [e for e in rx['events'] if e['module'].endswith('USART0Rx') and e['event'] == 'read']
            writes = tx['events']
            if (bytes(x['byte'] for x in decoded) != expected or
                    bytes(x['byte'] for x in reads) != expected or
                    bytes(x['byte'] for x in writes) != raw or
                    any(type(t) is not int or not 0 <= w['time_ps'] <= t
                        for w, t in zip(writes, times))):
                raise ValueError(f'{side}: ordered RX/read/TX writes differ from decoded terminal bytes')
            selected = []
            for index, row in enumerate(rows):
                window = row[side]
                begin = row['input_time_ps']
                end = row['window_end_ps']
                frag = bytes.fromhex(window['fragment_hex'])
                positions = [n for n in range(len(raw) - len(frag) + 1)
                             if raw[n:n + len(frag)] == frag and
                             begin < times[n] <= times[n + len(frag) - 1] < end]
                if (row['command_index'] != index or
                        begin != round(commands[index]['time_s'] * 1e12) or
                        end != round((commands[index + 1]['time_s'] if index + 1 < len(commands)
                                     else plan['duration_s']) * 1e12) or
                        len(positions) != 1 or not frag or
                        window['start_ps'] != times[positions[0]] or
                        window['end_ps'] != times[positions[0] + len(frag) - 1]):
                    raise ValueError(f'{side}: selected TX fragment not unique and attested in input window')
                read_ps = reads[offsets[index]]['time_ps']
                decoded_ps = decoded[offsets[index]]['time_ps']
                write_ps = writes[positions[0]]['time_ps']
                byte_ps = times[positions[0]]
                if not begin <= decoded_ps <= read_ps <= write_ps <= byte_ps < end:
                    raise ValueError(f'{side}: selected RX/read/write/terminal order unclear')
                selected.append({'command_index': index, 'last_rx_decode_ps': decoded_ps,
                                 'last_udr_read_ps': read_ps, 'first_fragment_tx_write_ps': write_ps,
                                 'first_fragment_terminal_byte_ps': byte_ps,
                                 'rx_decode_to_udr_read_ps': read_ps - decoded_ps,
                                 'udr_read_to_tx_write_ps': write_ps - read_ps,
                                 'tx_write_to_terminal_byte_ps': byte_ps - write_ps})
            by_side[side] = selected
        deltas = [{field: b[field] - a[field] for field in (
                   'last_rx_decode_ps', 'last_udr_read_ps', 'first_fragment_tx_write_ps',
                   'first_fragment_terminal_byte_ps', 'rx_decode_to_udr_read_ps',
                   'udr_read_to_tx_write_ps', 'tx_write_to_terminal_byte_ps')}
                  for a, b in zip(by_side['original'], by_side['reconstructed'])]
        result.update(status='diagnostic_only', original_sha256=measured['original_sha256'],
                      candidate_sha256=measured['candidate_sha256'],
                      runner_sha256=measured['runner_sha256'],
                      circuit_sha256=measured['circuit_sha256'], sides=by_side,
                      candidate_minus_original_ps=deltas,
                      scope='Complete selected ordered RX/read/TX-write/terminal-byte boundaries; '
                            'no parser entry, source-line cost, RX causality or firmware equivalence')
    except (KeyError, IndexError, ValueError, TypeError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def write_segmentation(measured: dict, report: dict, windows: dict, path: Path) -> dict:
    result = segment_uart_path(measured, report, windows)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return result
