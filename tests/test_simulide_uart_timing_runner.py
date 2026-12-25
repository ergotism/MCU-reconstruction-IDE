"""Fake-runner regression: equal UART bytes and VCD cannot hide late TX."""
import sys
from pathlib import Path

import pytest

from core.emulator.simulide_automation import SimulIDEAutomation
from core.emulator.simulide_controller import SimulIDEError


def test_timing_opt_in_prevents_byte_only_pass_without_uart_vcd_channel(tmp_path, monkeypatch):
    circuit = tmp_path / 'circuit.sim1'
    circuit.write_text('<circuit version="1.1.0-SR2">\n'
                       '<item itemtype="MCU" CircId="mega2560-63" id="mega2560" Frequency="16 MHz" />\n'
                       '<item itemtype="SerialTerm" CircId="term" Baudrate="115200 _Bauds" />\n'
                       '<item itemtype="Connector" startpinid="term-pin0" endpinid="mega2560-63-PORTE0" />\n'
                       '<item itemtype="Connector" startpinid="term-pin1" endpinid="mega2560-63-PORTE1" />\n'
                       '</circuit>\n')
    original, candidate = tmp_path / 'original.hex', tmp_path / 'candidate.hex'
    original.write_text(':0100000000FF\n:00000001FF\n')
    candidate.write_text(':0100000001FE\n:00000001FF\n')
    runner = tmp_path / 'runner'
    runner.write_text('#!' + sys.executable + '\n' + '''
import hashlib, json, os, pathlib, sys
protocol = 'mcu-ide-simulide-runner-v1'
if sys.argv[1] == '--mcu-ide-capabilities':
    print(json.dumps(dict(protocol=protocol, mcus=['atmega2560'], fresh_instance=True,
         simulated_time=True, digital_inputs=True, vcd_capture=True,
         serial_uart=True, serial_timestamps=os.environ.get('FAKE_NO_CAP') != '1', uart_rx_trace=True)))
else:
    req = json.loads(sys.stdin.readline())
    out = pathlib.Path(req['output_vcd'])
    out.write_text('$timescale 1 ms $end\\n$scope module dut $end\\n'
                   '$var wire 1 ! Ch1 $end\\n$upscope $end\\n'
                   '$enddefinitions $end\\n#0\\n0!\\n#500\\n1!\\n#1000\\n')
    late = pathlib.Path(req['firmware']).name == 'candidate.hex'
    times = [300_000_000_000 + (1_000_000_000 if late else 0) + i * 90_000_000
             for i in range(2)]
    events = [dict(module='mega2560-63-USART0Rx', event=kind, byte=value,
                   overrun=False, pending=0, time_ps=250_000_000_000 + i*1000)
              for i, value in enumerate(b'I6\\n') for kind in ('decoded','read')]
    timestamp_hex = b''.join(t.to_bytes(8,'little') for t in times).hex()
    if os.environ.get('FAKE_MISSING_TIMES') == '1':
        timestamp_hex = None
    print(json.dumps(dict(protocol=protocol, mcu=req['mcu'], circ_id=req['circ_id'],
        circuit_sha256=req['circuit_sha256'], firmware_sha256=req['firmware_sha256'],
        applied_inputs=req['scenario']['inputs'], simulation_time_s=req['scenario']['duration_s'],
        vcd_path=str(out), vcd_sha256=hashlib.sha256(out.read_bytes()).hexdigest(),
        applied_serial=req['scenario']['serial']['inputs'],
        serial_terminal_id=req['scenario']['serial']['terminal_id'],
        serial_baudrate=req['scenario']['serial']['baudrate'], serial_tx_hex=b'OK'.hex(),
        serial_tx_time_ps_le64_hex=timestamp_hex,
        uart_rx_trace=dict(decoded_count=3, read_count=3, overrun_count=0,
                           truncated=False, events=events))))
''')
    runner.chmod(0o755)
    base = {'duration_s': 1.0, 'tolerance_s': .00002, 'inputs': [],
            'channels': {'dut.Ch1': 'dut.Ch1'},
            'serial': {'terminal_id': 'term', 'baudrate': 115200,
                       'capture_from_s': 0, 'inputs': [{'time_s': .25, 'text': 'I6\n'}],
                       'required_outputs': ['OK']}}
    legacy = SimulIDEAutomation(runner).verify(circuit, 'mega2560-63', 'atmega2560',
                                              original, candidate, base, tmp_path / 'legacy')['report']
    assert legacy['serial_matched'] and legacy['mismatch_count'] == 0
    assert legacy['matched_observations'] and 'serial_timing' not in legacy
    base['serial']['timing_tolerance_s'] = .00002
    base['serial']['timing_diagnostic_from_s'] = .25
    checked = SimulIDEAutomation(runner).verify(circuit, 'mega2560-63', 'atmega2560',
                                               original, candidate, base, tmp_path / 'checked')['report']
    assert checked['serial_matched'] and not checked['matched_observations']
    assert checked['mismatch_count'] == 1
    assert checked['mismatches'][0]['signal'] == 'UART_TX'
    assert checked['mismatches'][0]['field'] == 'byte_time'
    assert checked['serial_timing']['max_delta_ps'] == 1_000_000_000
    assert checked['serial_post_boundary_timing']['compared_bytes'] == 2
    assert checked['equivalence_proven'] is False
    monkeypatch.setenv('FAKE_MISSING_TIMES', '1')
    with pytest.raises(SimulIDEError, match='UART'):
        SimulIDEAutomation(runner).verify(circuit, 'mega2560-63', 'atmega2560',
                                        original, candidate, base, tmp_path / 'missing-times')
    monkeypatch.delenv('FAKE_MISSING_TIMES')
    monkeypatch.setenv('FAKE_NO_CAP', '1')
    with pytest.raises(SimulIDEError, match='временные метки UART'):
        SimulIDEAutomation(runner).verify(circuit, 'mega2560-63', 'atmega2560',
                                        original, candidate, base, tmp_path / 'no-capability')
