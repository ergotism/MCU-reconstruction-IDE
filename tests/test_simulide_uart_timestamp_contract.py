"""End-to-end fake runner attestation, including a missing advertised timestamp."""
import sys
from pathlib import Path

import pytest

from core.emulator.simulide_automation import SimulIDEAutomation
from core.emulator.simulide_controller import SimulIDEError
from integrations.simulide_sr2.uart_smoke import MCU, TERM, fixture


def _runner(path: Path, *, omit_time=False, invalid_sp=False):
    script = path / "runner"
    script.write_text('#!' + sys.executable + '\n' + '''
import json, sys, pathlib, hashlib
p = 'mcu-ide-simulide-runner-v1'
if sys.argv[1] == '--mcu-ide-capabilities':
    print(json.dumps(dict(protocol=p, mcus=['atmega2560'], fresh_instance=True,
         simulated_time=True, digital_inputs=True, vcd_capture=True,
         serial_uart=True, serial_timestamps=True, physical_sp_samples=True,
         uart_rx_trace=True)))
else:
    req = json.loads(sys.stdin.readline())
    out = pathlib.Path(req['output_vcd'])
    out.write_text('$timescale 1 ms $end\\n$scope module dut $end\\n'
                   '$var wire 1 ! Ch1 $end\\n$upscope $end\\n'
                   '$enddefinitions $end\\n#0\\n0!\\n#500\\n1!\\n#1000\\n')
    tx = b'OK' if pathlib.Path(req['firmware']).name == 'original.hex' else b'O'
    times = [300_000_000_000 + i * 90_000_000 for i in range(len(tx))]
    result = dict(protocol=p, mcu=req['mcu'], circ_id=req['circ_id'],
                  circuit_sha256=req['circuit_sha256'], firmware_sha256=req['firmware_sha256'],
                  applied_inputs=req['scenario']['inputs'], simulation_time_s=req['scenario']['duration_s'],
                  vcd_path=str(out), vcd_sha256=hashlib.sha256(out.read_bytes()).hexdigest(),
                  applied_serial=req['scenario']['serial']['inputs'],
                  serial_terminal_id=req['scenario']['serial']['terminal_id'],
                  serial_baudrate=req['scenario']['serial']['baudrate'], serial_tx_hex=tx.hex(),
                  uart_rx_trace=dict(decoded_count=3, read_count=3, overrun_count=0,
                       truncated=False, events=[
                           dict(module='mega2560-63-USART0Rx', event=kind, byte=byte,
                                overrun=False, pending=0, time_ps=260_000_000_000+i*1_000_000)
                           for i, byte in enumerate(b'G5\\n') for kind in ('decoded', 'read')]),
                  physical_sp_samples=dict(count=1000, first=0x21ff, last=0x21fe,
                      min=0x21e0, min_time_ps=250_000_000_000, ram_start=0x200,
                      ram_end=0x21ff, outside_sram_count=0, checkpoints=[],
                      first_outside_sp=None, first_outside_pc_word=None,
                      first_outside_time_ps=None))
    if INVALID_SP and pathlib.Path(req['firmware']).name == 'candidate.hex':
        result['physical_sp_samples'].update(min=0x100, outside_sram_count=2,
            first_outside_sp=0xffff, first_outside_pc_word=0x1234,
            first_outside_time_ps=62_000_000_000)
    if not OMIT_TIME:
        result['serial_tx_time_ps_le64_hex'] = b''.join(t.to_bytes(8, 'little') for t in times).hex()
    print(json.dumps(result))
'''.replace('OMIT_TIME', 'True' if omit_time else 'False')
   .replace('INVALID_SP', 'True' if invalid_sp else 'False'))
    script.chmod(0o755)
    return script


@pytest.mark.parametrize('omit_time,invalid_sp', [(False, False), (True, False), (False, True)])
def test_runner_uart_times_attested_and_reported(tmp_path, omit_time, invalid_sp):
    tree = Path(__file__).resolve().parents[1] / '.cache/simulide-sr2'
    if not (tree / 'resources/data/arduino/Mega/Mega.sim1').is_file():
        pytest.skip('Pinned SR2 checkout required')
    circuit = fixture(tree, tmp_path)
    original = tmp_path / 'original.hex'
    candidate = tmp_path / 'candidate.hex'
    original.write_text(':0100000000FF\n:00000001FF\n')
    candidate.write_text(':0100000001FE\n:00000001FF\n')
    scenario = {'duration_s': 1.0, 'inputs': [], 'channels': {'dut.Ch1': 'dut.Ch1'},
                'serial': {'terminal_id': TERM, 'baudrate': 115200, 'capture_from_s': .25,
                           'inputs': [{'time_s': .25, 'text': 'G5\n'}]}}
    runner = _runner(tmp_path, omit_time=omit_time, invalid_sp=invalid_sp)
    if omit_time:
        with pytest.raises(SimulIDEError, match='метку времени'):
            SimulIDEAutomation(runner).verify(circuit, MCU, 'atmega2560', original,
                                             candidate, scenario, tmp_path / 'out')
    else:
        report = SimulIDEAutomation(runner).verify(circuit, MCU, 'atmega2560', original,
                                                   candidate, scenario, tmp_path / 'out')['report']
        assert report['serial_timestamps_available'] is True
        assert report['serial_original_time_ps'] == [300_000_000_000, 300_090_000_000]
        assert report['serial_reconstructed_time_ps'] == [300_000_000_000]
        uart_mismatch = next(m for m in report['mismatches'] if m['signal'] == 'UART')
        assert uart_mismatch['original_first_difference_time_ps'] == 300_090_000_000
        assert uart_mismatch['reconstructed_first_difference_time_ps'] is None
        assert report['serial_matched'] is False
        assert report['physical_sp_reconstructed']['min'] == (0x100 if invalid_sp else 0x21e0)
        if invalid_sp:
            assert report['mismatches'][-1]['field'] == 'outside_sram'
            assert report['mismatches'][-1]['first_sp'] == 0xffff
