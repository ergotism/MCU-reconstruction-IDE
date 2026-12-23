"""Generic VCD tests: signal identity, timing, unknowns and safe failure."""
from pathlib import Path
import pytest
from core.emulator.simulide_vcd import VcdError, read_vcd, compare_vcd


def _vcd(path: Path, variables: str, events: str, scale: str = '1 ms') -> Path:
    path.write_text(f'$timescale {scale} $end\n$scope module logic $end\n{variables}'
                    '$upscope $end\n$enddefinitions $end\n'
                    f'$dumpvars\n$end\n{events}', encoding='utf-8')
    return path


def test_arbitrary_multichannel_without_pin_13(tmp_path):
    variables = '$var wire 1 ! LED_A $end\n$var wire 1 # BUTTON $end\n'
    a = _vcd(tmp_path / 'a.vcd', variables, '#0\n0!\n1#\n#50\n1!\n#100\n0!\n0#\n#200\n')
    b = _vcd(tmp_path / 'b.vcd', variables, '#0\n0!\n1#\n#51\n1!\n#101\n0!\n0#\n#200\n')
    report = compare_vcd(a, b, tolerance_s=0.002)
    assert set(report['signal_map']) == {'logic.LED_A', 'logic.BUTTON'}
    assert report['matched_observations'] and not report['equivalence_proven']
    assert report['mismatch_count'] == 0
    assert len(report['original']['sha256']) == 64


def test_extra_blinks_and_missing_channels_are_not_silent_pass(tmp_path):
    a = _vcd(tmp_path / 'a.vcd', '$var wire 1 ! PA0 $end\n$var wire 1 # PA1 $end\n',
             '#0\n0!\n0#\n#20\n1!\n#30\n0!\n#100\n')
    b = _vcd(tmp_path / 'b.vcd', '$var wire 1 $ PA0 $end\n',
             '#0\n0$\n#20\n1$\n#30\n0$\n#40\n1$\n#50\n0$\n#100\n')
    result = compare_vcd(a, b)
    assert not result['matched_observations'] and result['inconclusive']
    assert result['uncompared_original'] == ['logic.PA1']
    assert any(item.get('field') == 'edge_count' for item in result['mismatches'])


def test_signal_mapping_and_differing_timescales(tmp_path):
    a = _vcd(tmp_path / 'a.vcd', '$var wire 1 ! GPIOn $end\n', '#0\n0!\n#5\n1!\n#10\n', '1 ms')
    b = _vcd(tmp_path / 'b.vcd', '$var wire 1 @ Ch7 $end\n', '#0\n0@\n#5000\n1@\n#10000\n', '1 us')
    assert compare_vcd(a, b)['inconclusive']
    result = compare_vcd(a, b, signal_map={'logic.GPIOn': 'logic.Ch7'}, tolerance_s=0)
    assert result['matched_observations']


def test_vector_channels_are_reported_as_unobserved(tmp_path):
    variables = '$var wire 1 ! pin $end\n$var wire 8 # bus $end\n'
    a = _vcd(tmp_path / 'a.vcd', variables, '#0\n0!\nb00000000 #\n#5\n1!\nb00000001 #\n#10\n')
    b = _vcd(tmp_path / 'b.vcd', variables, '#0\n0!\nb00000000 #\n#5\n1!\nb00000010 #\n#10\n')
    report = compare_vcd(a, b)
    assert report['inconclusive'] and not report['matched_observations']
    assert report['original']['unsupported_signals'] == ['logic.bus']


def test_unknown_or_constant_is_inconclusive(tmp_path):
    vars = '$var wire 1 ! pin $end\n'
    a = _vcd(tmp_path / 'a.vcd', vars, '#0\nx!\n#20\n1!\n#30\n')
    b = _vcd(tmp_path / 'b.vcd', vars, '#0\n1!\n#20\n1!\n#30\n')
    assert compare_vcd(a, b)['inconclusive']
    a.write_text(a.read_text().replace('x!', '1!'))
    assert compare_vcd(a, b)['inconclusive']


@pytest.mark.parametrize('events', ['#4\n0!\n#3\n1!\n', '#-1\n0!\n', '#x\n0!\n'])
def test_bad_timestamps_rejected(tmp_path, events):
    path = _vcd(tmp_path / 'bad.vcd', '$var wire 1 ! signal $end\n', events)
    with pytest.raises(VcdError):
        read_vcd(path)


def test_vcd_size_and_tolerance_limits(tmp_path):
    path = tmp_path / 'huge.vcd'
    path.write_bytes(b'x' * (8 * 1024 * 1024 + 1))
    with pytest.raises(VcdError):
        read_vcd(path)
    a = _vcd(tmp_path / 'a.vcd', '$var wire 1 ! pin $end\n', '#0\n0!\n#5\n1!\n#10\n')
    with pytest.raises(VcdError):
        compare_vcd(a, a, tolerance_s=float('nan'))
