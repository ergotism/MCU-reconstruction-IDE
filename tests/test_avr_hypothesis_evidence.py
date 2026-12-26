import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from tools.collect_avr_hypothesis_evidence import collect, HYPOTHESES
from tools.verify_asm_before_cpp_io import verify, observe_existing


@pytest.mark.parametrize('mcu', ['atmega328p', 'atmega2560'])
def test_real_cross_mcu_asm_gate_fixture(tmp_path, mcu):
    if not all(shutil.which(tool) for tool in ('avr-gcc', 'avr-objcopy', 'avr-objdump')):
        pytest.skip('AVR toolchain runs this test in CI')
    source = tmp_path / 'fixture.c'
    source.write_text('#include <avr/io.h>\nint main(void) { DDRB |= _BV(PB0); '
                      'for (;;) { PORTB ^= _BV(PB0); } }\n')
    elf = tmp_path / 'fixture.elf'
    original = tmp_path / 'fixture.hex'
    subprocess.run(['avr-gcc', '-mmcu=' + mcu, '-Os', str(source), '-o', str(elf)], check=True)
    subprocess.run(['avr-objcopy', '-O', 'ihex', '-R', '.eeprom', str(elf), str(original)], check=True)
    result = verify(original, tmp_path / 'asm-gate', mcu=mcu)
    assert result['status'] == 'exact_loaded_image', result.get('reason')
    assert result['image_bit_exact'] is True
    assert result['equivalence_proven'] is False


def test_missing_and_malformed_evidence_do_not_create_a_pass(tmp_path):
    first = HYPOTHESES['rx_isr_overlap_not_all_latency'][0]
    p = tmp_path / first
    p.parent.mkdir(parents=True)
    p.write_text('not json')
    report = collect(tmp_path, revision='head', runner_revision='pinned')
    assert report['equivalence_proven'] is False
    assert set(report['hypotheses']) == set(HYPOTHESES)
    assert report['hypotheses']['rx_isr_overlap_not_all_latency']['state'] == 'not_verified'
    assert report['hypotheses']['rx_isr_overlap_not_all_latency']['sources'][0]['state'] == 'not_verified'
    p.write_text('{"status":"diagnostic_only","mismatch_count":17}')
    next_path = tmp_path / HYPOTHESES['rx_isr_overlap_not_all_latency'][1]
    next_path.parent.mkdir(parents=True)
    next_path.write_text('{"status":"not_verified"}')
    report = collect(tmp_path, revision='head', runner_revision='pinned')
    finding = report['hypotheses']['rx_isr_overlap_not_all_latency']
    assert finding['state'] == 'not_verified'  # a source says not_verified
    assert finding['conclusion'] == 'not_inferred'
    assert finding['sources'][0]['sha256'] == hashlib.sha256(p.read_bytes()).hexdigest()
    assert finding['sources'][1]['fields']['status'] == 'not_verified'


def test_roundtrip_exact_skips_redundant_io_and_records_identity(tmp_path):
    original = tmp_path / 'original.hex'
    original.write_text(':00000001FF\n')
    output = tmp_path / 'results'

    def fake_round_trip(self, firmware, asm, rebuilt, mcu_type):
        Path(asm).write_text('asm')
        Path(rebuilt).write_text(original.read_text())
        return {'success': True, 'verification': {
            'is_exact_match': True, 'sha256_original': 'imagehash',
            'sha256_reassembled': 'imagehash', 'match_percent_bits': 100.0}}

    with patch('tools.verify_asm_before_cpp_io.AVRBackend.round_trip_verify', fake_round_trip):
        result = verify(original, output, mcu='atmega2560')
    assert result['status'] == 'exact_loaded_image'
    assert result['asm_vs_original_io'] == 'redundant_exact_image'
    assert result['cpp_vs_original_io'] == 'not_verified'
    assert result['equivalence_proven'] is False
    assert json.loads((output / 'summary.json').read_text()) == result


def test_roundtrip_failure_and_difference_never_fabricate_io(tmp_path):
    original = tmp_path / 'original.hex'
    original.write_text(':00000001FF\n')
    output = tmp_path / 'results'
    with patch('tools.verify_asm_before_cpp_io.AVRBackend.round_trip_verify',
               return_value={'success': False, 'stage': 'assemble', 'error': 'unsupported'}):
        failed = verify(original, output, mcu='atmega2560')
    assert failed['status'] == 'not_verified'
    assert failed['roundtrip_stage'] == 'assemble'

    def different(self, firmware, asm, rebuilt, mcu_type):
        Path(asm).write_text('asm')
        Path(rebuilt).write_text(':0100000000FF\n:00000001FF\n')
        return {'success': True, 'verification': {'is_exact_match': False,
                 'sha256_original': 'first', 'sha256_reassembled': 'second',
                 'match_percent_bits': 80, 'mismatches': [{'address': '0x0'}]}}
    with patch('tools.verify_asm_before_cpp_io.AVRBackend.round_trip_verify', different):
        mismatch = verify(original, output, mcu='atmega2560')
    assert mismatch['status'] == 'different_loaded_image'
    assert mismatch['asm_vs_original_io'] == 'not_verified'
    assert mismatch['mismatches'] == [{'address': '0x0'}]

    scenario = tmp_path / 'scenario.json'
    scenario.write_text('{}')
    with patch('tools.compare_simulide_pair.compare', return_value={'status': 'mismatch', 'mismatch_count': 4}) as compare:
        observed = observe_existing(original, output, mcu='atmega2560', circ_id='mega2560-63',
                                    runner=tmp_path / 'simulide', circuit=tmp_path / 'circuit.sim1',
                                    scenarios={'post-ready': scenario})
        assert compare.call_args.args[2] == 'mega2560-63'
    assert observed['asm_vs_original_io'] == 'observations_recorded_not_equivalence'
    assert observed['io_observations']['post-ready']['mismatch_count'] == 4
    assert observed['cpp_vs_original_io'] == 'not_verified'
    (output / 'roundtrip.hex').write_text('changed')
    with pytest.raises(ValueError, match='changed'):
        observe_existing(original, output, mcu='atmega2560', circ_id='mega2560-63',
                         runner=tmp_path / 'simulide', circuit=tmp_path / 'circuit.sim1',
                         scenarios={'post-ready': scenario})
