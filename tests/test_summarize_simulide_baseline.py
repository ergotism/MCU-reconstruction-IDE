"""A compact CI baseline cannot convert missing attestation into a PASS."""
import json

import pytest

from tools.summarize_simulide_baseline import digest, summarize_run, write_summary, BaselineError


def _fixture(tmp_path):
    runner, circuit, original, candidate = [tmp_path / x for x in
                                             ('runner', 'circuit.sim1', 'original.hex', 'candidate.hex')]
    for path, data in ((runner, b'runner'), (circuit, b'circuit'),
                       (original, b'a'), (candidate, b'b')):
        path.write_bytes(data)
    scenario = tmp_path / 'scenario.json'
    plan = {'duration_s': .1, 'tolerance_s': .00002, 'channels': {'pin': 'pin'},
            'inputs': [], 'serial': {'terminal_id': 'term', 'baudrate': 115200,
                                    'capture_from_s': 0, 'inputs': [{'time_s': .05, 'text': 'X'}]}}
    scenario.write_text(json.dumps(plan))
    measured = {**plan, 'serial': {**plan['serial'], 'required_outputs': []}}
    vcds = [tmp_path / f'{side}.vcd' for side in ('original', 'reconstructed')]
    for path in vcds:
        path.write_bytes(b'vcd')
    runs = []
    for firmware, vcd in zip((original, candidate), vcds):
        runs.append({'request': {'firmware': str(firmware), 'firmware_sha256': digest(firmware),
                                 'circuit': str(circuit), 'circuit_sha256': digest(circuit),
                                 'output_vcd': str(vcd), 'scenario': measured},
                     'response': {'firmware_sha256': digest(firmware),
                                  'circuit_sha256': digest(circuit), 'vcd_sha256': digest(vcd)}})
    report = {'runner_binary_sha256': digest(runner),
              'runner_protocol': 'protocol', 'runner_capabilities': {'protocol': 'protocol'},
              'circuit_source_sha256': digest(circuit), 'equivalence_proven': False,
              'mismatch_count': 1, 'mismatches': [{'signal': 'pin', 'edge': 1}],
              'scenario': measured, 'runs': runs, 'serial_matched': True,
              'serial_original_hex': '4f', 'serial_reconstructed_hex': '4f',
              'inconclusive': False}
    for side, vcd, run in zip(('original', 'reconstructed'), vcds, runs):
        report[side] = {'sha256': digest(vcd)}
        report.update({f'uart_rx_{side}': {'truncated': False, 'events': [
            {'module': 'USART0Rx', 'event': 'decoded', 'byte': 88},
            {'module': 'USART0Rx', 'event': 'read', 'byte': 88}],
            'decoded_count': 1, 'read_count': 1, 'overrun_count': 0},
            f'uart_rx_delivery_{side}': {'complete': True, 'expected_hex': '58', 'decoded_hex': '58'},
            f'uart_rx_enable_{side}': {'truncated': False, 'steps_before_first_usart0_enable': 100,
                                      'events': [{'module': 'USART0', 'enabled': True,
                                                  'time_ps': 10_000_000}]},
            f'uart_tx_write_{side}': {'truncated': False, 'count': 1, 'events': [
                {'byte': 79, 'time_ps': 20_000_000}]},
            f'uart_rx_irq_{side}': {'truncated': False, 'entry_count': 1, 'exit_count': 1},
            f'serial_{side}_hex': '4f', f'serial_{side}_time_ps': [21_000_000],
            f'physical_sp_{side}': {'outside_sram_count': 0}})
        run['response']['serial_tx_hex'] = report[f'serial_{side}_hex']
        for trace in ('uart_rx_trace', 'uart_rx_irq_trace', 'uart_rx_enable_trace', 'uart_tx_write_trace'):
            run['response'][trace] = report[f'{trace[:-6]}_{side}']
    report_path = tmp_path / 'report.json'
    report_path.write_text(json.dumps(report))
    manifest = tmp_path / 'comparison.json'
    manifest.write_text(json.dumps({'status': 'mismatch', 'report_path': str(report_path),
                                    'original_sha256': digest(original), 'candidate_sha256': digest(candidate),
                                    'mismatch_count': 1, 'equivalence_proven': False}))
    args = {'runner': runner, 'circuit': circuit, 'original': original,
            'candidate': candidate, 'scenario': scenario, 'manifest': manifest}
    return args, report, report_path


def test_attested_comparison_has_bounded_measurements_not_equivalence(tmp_path):
    args, _, _ = _fixture(tmp_path)
    value = summarize_run(**args)
    assert value['status'] == 'mismatch'
    assert value['equivalence_proven'] is False
    assert value['vcd_mismatch_count'] == 1
    assert value['sides']['reconstructed']['steps_before_rxen0'] == 100
    assert value['sides']['reconstructed']['rx_fifo_overruns'] == 0
    assert value['sides']['reconstructed']['input_at_decoder'] is True


def test_changed_runner_or_missing_rxen_is_not_zero(tmp_path):
    args, report, path = _fixture(tmp_path)
    args['runner'].write_bytes(b'new runner')
    try:
        summarize_run(**args)
        assert False, 'changed runner must be rejected'
    except BaselineError:
        pass
    args['runner'].write_bytes(b'runner')
    report['uart_rx_enable_reconstructed']['events'] = []
    path.write_text(json.dumps(report))
    summary = write_summary(runner=args['runner'], circuit=args['circuit'],
                            specs=[{'label': 'early', **args}], output=tmp_path / 'summary.json')
    assert summary['status'] == 'not_verified'
    assert summary['runs']['early']['status'] == 'not_verified'
    assert (tmp_path / 'summary.json').is_file()


def test_report_cannot_invent_uart_or_vcd_evidence(tmp_path):
    args, report, path = _fixture(tmp_path)
    report['runs'][1]['response']['serial_tx_hex'] = '00'
    path.write_text(json.dumps(report))
    with pytest.raises(BaselineError, match='UART'):
        summarize_run(**args)
    report['runs'][1]['response']['serial_tx_hex'] = '4f'
    report['runs'][1]['response']['vcd_sha256'] = '0' * 64
    path.write_text(json.dumps(report))
    with pytest.raises(BaselineError, match='VCD'):
        summarize_run(**args)


def test_indirect_trace_must_match_selected_fresh_run(tmp_path):
    args, report, path = _fixture(tmp_path)
    report['runner_capabilities']['indirect_data_pre_rxen_trace'] = True
    for side, run in zip(('original', 'reconstructed'), report['runs']):
        report[f'indirect_data_{side}'] = {'count': 1, 'events': [{'address': 0x200}]}
        run['response']['indirect_data_pre_rxen_trace'] = report[f'indirect_data_{side}'].copy()
    path.write_text(json.dumps(report))
    assert summarize_run(**args)['status'] == 'mismatch'
    report['indirect_data_reconstructed']['count'] = 2
    path.write_text(json.dumps(report))
    with pytest.raises(BaselineError, match='attestation'):
        summarize_run(**args)
    report['indirect_data_reconstructed']['count'] = 1
    del report['runs'][0]['response']['indirect_data_pre_rxen_trace']
    path.write_text(json.dumps(report))
    with pytest.raises(BaselineError, match='attestation'):
        summarize_run(**args)


def test_optional_absent_experiment_never_becomes_measured(tmp_path):
    args, _, _ = _fixture(tmp_path)
    missing = {**args, 'label': 'variant', 'manifest': tmp_path / 'absent.json', 'required': False}
    result = write_summary(runner=args['runner'], circuit=args['circuit'],
                           specs=[{'label': 'control', **args}, missing],
                           output=tmp_path / 'summary.json')
    assert result['status'] == 'measured'
    assert result['runs']['variant']['status'] == 'not_verified'
    assert result['runs']['control']['mismatch_count'] == 1
