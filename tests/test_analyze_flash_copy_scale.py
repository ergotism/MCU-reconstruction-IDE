"""Fixture-size comparisons must keep provenance and failed RX explicit."""
from copy import deepcopy

from tools.analyze_flash_copy_scale import analyze, write_analysis


def _sample(n):
    return {'status': 'mismatch', 'equivalence_proven': False,
            'runner_sha256': 'r', 'circuit_sha256': 'c', 'scenario_sha256': 's',
            'original_sha256': f'o{n}', 'candidate_sha256': f'v{n}',
            'mismatch_count': 2, 'vcd_mismatch_count': 2, 'uart_text_matched': True,
            'sides': {'original': {'rxen0_time_ps': 100 + n * 5,
                                   'steps_before_rxen0': 20 + n,
                                   'input_at_decoder': True, 'physical_sp_outside_sram_count': 0},
                      'reconstructed': {'rxen0_time_ps': 200 + n * 50,
                                        'steps_before_rxen0': 40 + n * 10,
                                        'input_at_decoder': True,
                                        'physical_sp_outside_sram_count': 0}}}


def test_report_is_observed_slope_not_equivalence(tmp_path):
    samples = [(32, _sample(32)), (256, _sample(256)), (512, _sample(512))]
    report = write_analysis(samples, tmp_path / 'scale.json')
    assert report['status'] == 'diagnostic_only'
    assert report['equivalence_proven'] is False
    assert report['measurements'][0]['startup_gap_ps'] == 100 + 32 * 45
    assert report['adjacent_observed_differences'][0]['candidate_rxen_ps_per_extra_byte'] == 50
    assert (tmp_path / 'scale.json').is_file()


def test_missing_rx_or_changed_provenance_is_not_zero(tmp_path):
    samples = [(32, _sample(32)), (256, _sample(256))]
    for key, value in (('scenario_sha256', 'different'), ('status', 'not_verified')):
        broken = deepcopy(samples)
        broken[1][1][key] = value
        assert write_analysis(broken, tmp_path / 'fail.json')['status'] == 'not_verified'
    broken = deepcopy(samples)
    broken[1][1]['sides']['reconstructed']['input_at_decoder'] = False
    assert write_analysis(broken, tmp_path / 'fail.json')['status'] == 'not_verified'
    broken = deepcopy(samples)
    broken[1][1]['sides']['reconstructed']['rxen0_time_ps'] = None
    assert write_analysis(broken, tmp_path / 'fail.json')['status'] == 'not_verified'
    assert analyze(samples)['status'] == 'diagnostic_only'
