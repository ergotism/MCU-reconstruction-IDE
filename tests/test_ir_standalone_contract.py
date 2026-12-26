"""IR candidate does not silently masquerade as an Arduino sketch."""
from pathlib import Path
import shutil
import subprocess

import pytest

from core.analysis.ir_cpp_emitter import emit_cpp
from core.analysis.ir_program import build_ir_program


@pytest.mark.parametrize('fixture,mcu', [('ir_timer_table.asm', 'atmega328p'),
                                          ('ir_mega_switch.asm', 'atmega2560')])
def test_standalone_codegen_refuses_arduino_core_at_preprocessing(tmp_path, fixture, mcu):
    asm = (Path(__file__).parent / 'fixtures' / fixture).read_text()
    code = emit_cpp(build_ir_program(asm, mcu_type=mcu, f_cpu=16_000_000)).code
    assert code is not None
    assert 'int main() {' in code
    assert 'fw::vsp = RAMEND;' in code  # virtual firmware stack, not hardware SP
    assert 'vsp_set(' in code
    assert '#if defined(ARDUINO)' in code
    assert 'setup()/loop() conversion is not implemented' in code
    if not shutil.which('g++'):
        pytest.skip('host preprocessor unavailable')
    # The contract runs before AVR headers: a wrongly selected Arduino build
    # fails with a deliberate error rather than a duplicate core main/ISR.
    src = tmp_path / 'candidate.cpp'
    src.write_text(code)
    rejected = subprocess.run(['g++', '-E', '-DARDUINO=10819', str(src)],
                              capture_output=True, text=True, check=False)
    assert rejected.returncode != 0
    assert 'Standalone reconstructed AVR C++' in rejected.stderr
