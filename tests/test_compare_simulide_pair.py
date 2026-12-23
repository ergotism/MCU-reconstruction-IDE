from tools.compare_simulide_pair import compare


def test_identical_images_are_not_reported_as_a_two_firmware_comparison(tmp_path):
    a, b = tmp_path / 'a.hex', tmp_path / 'b.hex'
    a.write_text(':00000001FF\n')
    b.write_bytes(a.read_bytes())
    result = compare(tmp_path / 'no-runner', tmp_path / 'no-circuit', 'MCU', 'atmega2560',
                     a, b, tmp_path / 'no-scenario', tmp_path / 'out')
    assert result['status'] == 'not_verified'
    assert result['original_sha256'] == result['candidate_sha256']
    assert result['equivalence_proven'] is False
    assert 'identical' in result['error']
    assert (tmp_path / 'out/comparison.json').is_file()
