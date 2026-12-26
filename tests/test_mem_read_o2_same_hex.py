from copy import deepcopy
from unittest.mock import patch

import pytest

from tools.probe_avr_mem_read_o2_trial import same_hex_control


def _report(sha):
    signals = {'selected': {'edges': [[0.1, 1]], 'initial_level': 0}}
    report = {'runner_binary_sha256': 'r', 'circuit_source_sha256': 'c',
              'matched_observations': True, 'serial_matched': True,
              'serial_timestamps_available': True,
              'serial_original_hex': '6162', 'serial_reconstructed_hex': '6162',
              'serial_original_time_ps': [1, 2], 'serial_reconstructed_time_ps': [1, 2],
              'original': {'signals': signals}, 'reconstructed': {'signals': signals},
              'runs': [{'request': {'firmware_sha256': sha}},
                       {'request': {'firmware_sha256': sha}}]}
    return report


def test_variant_replay_checks_prior_image_timestamps_gpio_and_identity(tmp_path):
    firmware = tmp_path / 'fw.hex'
    firmware.write_bytes(b'firmware')
    import hashlib
    sha = hashlib.sha256(firmware.read_bytes()).hexdigest()
    earlier = _report(sha)
    kwargs = dict(runner=tmp_path / 'runner', circuit=tmp_path / 'circuit',
                  firmware=firmware, scenario={'duration_s': .2}, earlier=earlier,
                  expected_sha256=sha, output=tmp_path / 'out')
    with patch('tools.probe_avr_mem_read_o2_trial.SimulIDEAutomation') as automation:
        automation.return_value.verify.return_value = {'report': _report(sha)}
        assert same_hex_control(**kwargs)['same_hex_exact_repeat'] is True
        for mutate in (
            lambda r: r['serial_original_time_ps'].__setitem__(0, 2),
            lambda r: r['original']['signals']['selected']['edges'].append([0.2, 0]),
            lambda r: r['runs'][1]['request'].update(firmware_sha256='b' * 64),
            lambda r: r.update(serial_timestamps_available=False),
            lambda r: r.update(serial_timing={'matched': False, 'max_delta_ps': 1}),
            lambda r: r.update(circuit_source_sha256='other'),
        ):
            changed = deepcopy(_report(sha))
            mutate(changed)
            automation.return_value.verify.return_value = {'report': changed}
            with pytest.raises(ValueError):
                same_hex_control(**kwargs)
    with pytest.raises(ValueError, match='digest'):
        same_hex_control(**{**kwargs, 'expected_sha256': 'b' * 64})
