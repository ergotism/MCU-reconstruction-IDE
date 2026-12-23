"""Contract tests using a fake runner; never imply stock SR2 has this API."""
from pathlib import Path
import json
import sys
import pytest
from core.emulator.simulide_automation import SimulIDEAutomation, validate_scenario
from core.emulator.simulide_controller import SimulIDEError
from core.emulator.simulide_inspector import inspect_circuit


def _files(tmp_path):
    scheme = tmp_path / "circuit.sim1"
    scheme.write_text('<circuit version="1.1.0-SR2">\n'
                      '<item itemtype="MCU" CircId="mega328-1" id="mega328" Frequency="16 MHz" />\n'
                      '<item itemtype="Switch" CircId="Switch-2" />\n'
                      '<item itemtype="Connector" startpinid="mega328-1-PD2" '
                      'endpinid="Switch-2-out" />\n</circuit>\n')
    a, b = tmp_path / 'original.hex', tmp_path / 'reconstructed.hex'
    a.write_text(':0100000000FF\n:00000001FF\n')
    b.write_text(':0100000001FE\n:00000001FF\n')
    scenario = {"duration_s": 1.0, "inputs": [{"time_s": 0.5, "pinid": "Switch-2-out", "value": 1}],
                "channels": {"dut.Ch1": "dut.Ch1"}, "tolerance_s": 0.001}
    return scheme, a, b, scenario


def _runner(tmp_path, *, bad: str = '', capture_ms: int = 1000):
    script = tmp_path / 'runner'
    code = ('#!' + sys.executable + '\n'
        'import sys,json,hashlib,pathlib\n'
        'PROTOCOL="mcu-ide-simulide-runner-v1"\n'
        'if sys.argv[1] == "--mcu-ide-capabilities":\n'
        ' print(json.dumps({"protocol":PROTOCOL,"mcus":["atmega328p"],"fresh_instance":True,'
        '"simulated_time":True,"digital_inputs":True,"vcd_capture":True}))\n'
        'else:\n'
        ' req=json.loads(sys.stdin.readline())\n'
        ' out=pathlib.Path(req["output_vcd"])\n'
        ' out.write_text("$timescale 1 ms $end\\n$scope module dut $end\\n$var wire 1 ! Ch1 $end\\n"'
        f'"$upscope $end\\n$enddefinitions $end\\n#0\\n0!\\n#500\\n1!\\n#{capture_ms}\\n")\n'
        ' result={"protocol":PROTOCOL,"mcu":req["mcu"],"circ_id":req["circ_id"],'
        '"circuit_sha256":req["circuit_sha256"],"firmware_sha256":req["firmware_sha256"],'
        '"applied_inputs":req["scenario"]["inputs"],"simulation_time_s":req["scenario"]["duration_s"],'
        '"vcd_path":str(out),"vcd_sha256":hashlib.sha256(out.read_bytes()).hexdigest()}\n')
    if bad:
        code += f' result[{bad!r}]="wrong"\n'
    code += ' print(json.dumps(result))\n'
    script.write_text(code, encoding='utf-8')
    script.chmod(0o755)
    return script


def test_validate_explicit_pins_and_scenario(tmp_path):
    scheme, _, _, scenario = _files(tmp_path)
    inventory = inspect_circuit(scheme)
    assert validate_scenario(scenario, inventory, 'mega328-1')['inputs'][0]['pinid'] == 'Switch-2-out'
    scenario['inputs'][0]['pinid'] = 'fake-input'
    with pytest.raises(SimulIDEError, match='pinid'):
        validate_scenario(scenario, inventory, 'mega328-1')


def test_uart_gcode_is_not_silently_ignored(tmp_path):
    scheme, _, _, scenario = _files(tmp_path)
    scenario["serial_inputs"] = [{"time_s": 0.1, "text": "G1 X10\n"}]
    with pytest.raises(SimulIDEError, match="неподдерживаемые поля"):
        validate_scenario(scenario, inspect_circuit(scheme), "mega328-1")


def test_automated_two_fresh_runs_and_report(tmp_path):
    scheme, a, b, scenario = _files(tmp_path)
    runner = _runner(tmp_path)
    result = SimulIDEAutomation(runner).verify(scheme, 'mega328-1', 'atmega328p', a, b,
                                                 scenario, tmp_path / 'out')
    report = json.loads(Path(result['report_path']).read_text())
    assert len(report['runs']) == 2
    assert report['runs'][0]['request']['firmware'] != report['runs'][1]['request']['firmware']
    assert report['runs'][0]['request']['circuit'] != report['runs'][1]['request']['circuit']
    assert report['matched_observations'] and not report['equivalence_proven']
    assert scheme.read_text().count('Program=') == 0


def test_attestation_mismatch_never_returns_success(tmp_path):
    scheme, a, b, scenario = _files(tmp_path)
    runner = _runner(tmp_path, bad='firmware_sha256')
    with pytest.raises(SimulIDEError, match='firmware_sha256'):
        SimulIDEAutomation(runner).verify(scheme, 'mega328-1', 'atmega328p', a, b,
                                          scenario, tmp_path / 'out')


def test_large_edge_tolerance_cannot_hide_truncated_capture(tmp_path):
    scheme, a, b, scenario = _files(tmp_path)
    scenario['tolerance_s'] = 60.0
    runner = _runner(tmp_path, capture_ms=900)
    with pytest.raises(SimulIDEError, match='VCD не охватывает'):
        SimulIDEAutomation(runner).verify(scheme, 'mega328-1', 'atmega328p', a, b,
                                          scenario, tmp_path / 'out')


def test_runner_error_is_shown_even_with_nonzero_exit(tmp_path):
    fake = tmp_path / 'error-runner'
    fake.write_text('#!' + sys.executable + '\nimport json,sys\n'
                    'print(json.dumps({"protocol":"mcu-ide-simulide-runner-v1",'
                    '"error":"Unsupported circuit input"}))\nsys.exit(1)\n')
    fake.chmod(0o755)
    with pytest.raises(SimulIDEError, match='Unsupported circuit input'):
        SimulIDEAutomation(fake).capabilities()


def test_stock_binary_or_missing_capability_rejected(tmp_path):
    fake = tmp_path / 'not-a-runner'
    fake.write_text('#!' + sys.executable + '\nprint("hello")\n')
    fake.chmod(0o755)
    with pytest.raises(SimulIDEError, match='JSON'):
        SimulIDEAutomation(fake).capabilities()
