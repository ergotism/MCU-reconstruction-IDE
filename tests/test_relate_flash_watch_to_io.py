"""PC-to-I/O distances are reference-specific signed observations, not costs."""
from copy import deepcopy

from tools.relate_flash_watch_to_io import relate_watch


def _fixture():
    digest = 'a' * 64
    selection = {'reference_hex_sha256': digest, 'watch_flash_byte_addresses': [10],
                 'labels': {'10': 'unknown:candidate-entry'}}
    measured = {'original_sha256': digest, 'schedule': {'duration_s': .4,
                'serial': {'inputs': [{'time_s': .1, 'text': 'A\n'},
                                      {'time_s': .2, 'text': 'B\n'}]}}}
    report = {'runs': [{'request': {'firmware_sha256': digest}, 'response': {
        'selected_flash_pc_watch': {'addresses': [10], 'windows': [
            {'byte_address': 10, 'windows': [
                {'window': 0, 'steps': 0, 'first_time_ps': None},
                {'window': 1, 'steps': 2, 'first_time_ps': 130_000_000_000},
                {'window': 2, 'steps': 0, 'first_time_ps': None},
            ]}]}}}]}
    boundaries = {'status': 'diagnostic_only', 'equivalence_proven': False,
                  'original_sha256': digest, 'sides': {'original': [
                      {'last_decoded_s': .12, 'last_hardware_udr_read_s': .125,
                       'gpio_edge_s': .14},
                      {'last_decoded_s': .22, 'last_hardware_udr_read_s': .225,
                       'gpio_edge_s': .24}]}}
    return selection, measured, report, boundaries


def test_signed_offsets_only_for_visits_and_original_image():
    result = relate_watch(*_fixture())
    assert result['status'] == 'diagnostic_only'
    assert result['reference_only'] is True
    assert result['rows'][0]['steps_in_window'] == 2
    assert result['rows'][0]['signed_offsets'] == {
        'first_pc_minus_last_decoded_ps': 10_000_000_000,
        'first_pc_minus_udr_read_ps': 5_000_000_000,
        'gpio_edge_minus_first_pc_ps': 10_000_000_000}
    assert result['rows'][1]['signed_offsets'] is None
    assert result['equivalence_proven'] is False


def test_unattested_sha_or_pc_time_fails_closed():
    selection, measured, report, boundaries = _fixture()
    measured = deepcopy(measured)
    measured['original_sha256'] = 'b' * 64
    assert relate_watch(selection, measured, report, boundaries)['status'] == 'not_verified'
    measured['original_sha256'] = selection['reference_hex_sha256']
    report['runs'][0]['response']['selected_flash_pc_watch']['windows'][0]['windows'][1][
        'first_time_ps'] = 90_000_000_000
    assert relate_watch(selection, measured, report, boundaries)['status'] == 'not_verified'
