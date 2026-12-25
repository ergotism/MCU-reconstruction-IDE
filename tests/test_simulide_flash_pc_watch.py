"""Bounded, firmware-specific PC watches cannot masquerade as equivalence."""
import copy

import pytest

from core.emulator.simulide_automation import validate_flash_pc_watch, validate_scenario
from core.emulator.simulide_controller import SimulIDEError


def _trace():
    return {'selected_flash_pc_watch': {
        'addresses': [8], 'windows': [{'byte_address': 8, 'windows': [
            {'window': 0, 'steps': 3, 'first_time_ps': 100},
            {'window': 1, 'steps': 0, 'first_time_ps': None},
            {'window': 2, 'steps': 2, 'first_time_ps': 250_000_000_000},
        ]}]}}


def test_watch_windows_are_bounded_and_attested():
    inputs = [{'time_s': .1}, {'time_s': .2}]
    assert validate_flash_pc_watch(_trace(), [8], .4, inputs)['addresses'] == [8]
    for mutate in (
        lambda x: x['selected_flash_pc_watch'].update(addresses=[10]),
        lambda x: x['selected_flash_pc_watch']['windows'][0]['windows'][0].update(steps=-1),
        lambda x: x['selected_flash_pc_watch']['windows'][0]['windows'][1].update(first_time_ps=1),
        lambda x: x['selected_flash_pc_watch']['windows'][0]['windows'][2].update(first_time_ps=20),
        lambda x: x['selected_flash_pc_watch']['windows'][0]['windows'].pop(),
    ):
        sample = copy.deepcopy(_trace())
        mutate(sample)
        with pytest.raises(SimulIDEError):
            validate_flash_pc_watch(sample, [8], .4, inputs)


def test_watch_address_validation_is_optional_but_strict():
    base = {'duration_s': .4, 'channels': {'pin': 'pin'}, 'inputs': []}
    inventory = {'mcus': [{'CircId': 'mcu'}], 'nets': []}
    for addresses in ([], [1], [8, 8], [True], [524288], list(range(0, 34, 2))):
        with pytest.raises(SimulIDEError, match='watch_flash_byte_addresses'):
            validate_scenario({**base, 'watch_flash_byte_addresses': addresses}, inventory, 'mcu')
    assert validate_scenario({**base, 'watch_flash_byte_addresses': [0, 8]}, inventory, 'mcu')[
        'watch_flash_byte_addresses'] == [0, 8]
