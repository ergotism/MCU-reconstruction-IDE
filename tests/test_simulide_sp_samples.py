"""Fail-closed validation of physical AVR stack-pointer observation."""
import pytest

from core.emulator.simulide_automation import validate_physical_sp
from core.emulator.simulide_controller import SimulIDEError


VALID = {'count': 1000, 'first': 0x21ff, 'last': 0x2100,
         'min': 0x2000, 'min_time_ps': 250_000_000_000,
         'ram_end': 0x21ff, 'scope': 'post-instruction SP only'}


def test_sp_minimum_is_not_mislabeled_as_heap_or_free_memory():
    assert validate_physical_sp({'physical_sp_samples': VALID}, .5) == VALID


@pytest.mark.parametrize('changed', [
    {'count': 0}, {'count': True}, {'count': 1.5}, {'first': -1},
    {'first': 0x2200}, {'min': 0x2200}, {'min_time_ps': .5},
    {'min_time_ps': 600_000_000_000}, {'ram_end': None},
])
def test_sp_attestation_rejects_malformed_or_inconsistent_data(changed):
    with pytest.raises(SimulIDEError, match='стек|стека'):
        validate_physical_sp({'physical_sp_samples': {**VALID, **changed}}, .5)


def test_missing_sp_samples_rejected():
    with pytest.raises(SimulIDEError, match='стек'):
        validate_physical_sp({}, .5)
