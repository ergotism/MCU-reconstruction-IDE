"""Sparse PC windows are bounded, attest totals, and never assert coverage."""
from copy import deepcopy

import pytest

from core.emulator.simulide_automation import validate_pc_time_windows, validate_scenario
from core.emulator.simulide_controller import SimulIDEError


def _reply():
    return {'bounded_pc_time_windows': {'requested': [{'start_s': .1, 'end_s': .2}],
            'windows': [{'index': 0, 'total_steps': 10, 'distinct_pcs': 2,
                         'other_steps': 0, 'top_pcs': [
                             {'pc_word': 4, 'steps': 8}, {'pc_word': 6, 'steps': 2}]}]}}


def test_sparse_pc_histogram_contract():
    req = [{'start_s': .1, 'end_s': .2}]
    assert validate_pc_time_windows(_reply(), req, 1024)['windows'][0]['total_steps'] == 10
    mutations = (
        lambda x: x['bounded_pc_time_windows']['windows'][0].update(other_steps=1),
        lambda x: x['bounded_pc_time_windows']['windows'][0].update(distinct_pcs=3),
        lambda x: x['bounded_pc_time_windows']['windows'][0]['top_pcs'][0].update(pc_word=1024),
        lambda x: x['bounded_pc_time_windows']['windows'][0]['top_pcs'][1].update(steps=9),
        lambda x: x['bounded_pc_time_windows'].update(requested=[{'start_s': 0, 'end_s': .2}]),
    )
    for mutation in mutations:
        value = deepcopy(_reply())
        mutation(value)
        with pytest.raises(SimulIDEError):
            validate_pc_time_windows(value, req, 1024)


def test_scenario_windows_are_optional_and_fail_closed():
    base = {'duration_s': .4, 'channels': {'pin': 'pin'}, 'inputs': []}
    inventory = {'mcus': [{'CircId': 'mcu'}], 'nets': []}
    good = validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}]},
                             inventory, 'mcu')
    assert good['pc_time_windows'] == [{'start_s': .1, 'end_s': .2}]
    for windows in ([], [{}], [{'start_s': .2, 'end_s': .1}],
                    [{'start_s': .1, 'end_s': .5}],
                    [{'start_s': True, 'end_s': .2}],
                    [{'start_s': .1, 'end_s': .2}] * 9):
        with pytest.raises(SimulIDEError, match='pc_time_windows'):
            validate_scenario({**base, 'pc_time_windows': windows}, inventory, 'mcu')
