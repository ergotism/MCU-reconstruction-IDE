"""Fail-closed validation of physical AVR stack-pointer observation."""
import pytest

from core.emulator.simulide_automation import validate_physical_sp
from core.emulator.simulide_controller import SimulIDEError


VALID = {'count': 1000, 'first': 0x21ff, 'last': 0x2100,
         'min': 0x2000, 'min_time_ps': 250_000_000_000,
         'ram_start': 0x200, 'ram_end': 0x21ff, 'outside_sram_count': 0, 'checkpoints': [],
         'first_outside_sp': None, 'first_outside_pc_word': None, 'first_outside_time_ps': None,
         'scope': 'post-instruction SP only'}


def test_sp_minimum_is_not_mislabeled_as_heap_or_free_memory():
    assert validate_physical_sp({'physical_sp_samples': VALID}, .5) == VALID


@pytest.mark.parametrize('changed', [
    {'count': 0}, {'count': True}, {'count': 1.5}, {'first': -1},
    {'min': 0x2200}, {'min_time_ps': .5}, {'ram_start': 0x21ff},
    {'outside_sram_count': 1001}, {'outside_sram_count': True},
    {'outside_sram_count': 1}, {'first_outside_pc_word': 0},
    {'checkpoints': [{'sp': 0x1800, 'pc_word': -1, 'time_ps': 1, 'top_word_candidate': None}]},
    {'checkpoints': [{'sp': 0x1800, 'pc_word': 2, 'time_ps': 3, 'top_word_candidate': 0},
                     {'sp': 0x1900, 'pc_word': 3, 'time_ps': 4, 'top_word_candidate': 0}]},
    {'checkpoints': [{'sp': 0x1800, 'pc_word': 2, 'time_ps': 3, 'top_word_candidate': 0x1000000}]},
    {'min_time_ps': 600_000_000_000}, {'ram_end': None},
])
def test_sp_attestation_rejects_malformed_or_inconsistent_data(changed):
    with pytest.raises(SimulIDEError, match='стек|стека|SP'):
        validate_physical_sp({'physical_sp_samples': {**VALID, **changed}}, .5)


def test_out_of_bounds_sp_is_a_diagnostic_finding_not_a_transport_error():
    observed = {**VALID, 'count': 1000, 'last': 0xffff, 'min': 0x100,
                'outside_sram_count': 15, 'first_outside_sp': 0xffff,
                'first_outside_pc_word': 0x1234, 'first_outside_time_ps': 62_000_000_000,
                'checkpoints': [{'sp': 0x1800, 'pc_word': 0x1232, 'time_ps': 50_000_000_000,
                                 'top_word_candidate': 0x1235}]}
    assert validate_physical_sp({'physical_sp_samples': observed}, .5) == observed


def test_missing_sp_samples_rejected():
    with pytest.raises(SimulIDEError, match='стек'):
        validate_physical_sp({}, .5)


def test_bounded_real_sp_change_window_is_observation_not_call_stack():
    change = {'before': 0x1801, 'after': 0x1800, 'pc_word_before': 0x320e,
              'opcode_word_before': 0x940e,
              'pc_word_after_instruction': 0x320f, 'pc_word_after': 0x3210,
              'time_ps': 49_000_000_000}
    exit_change = {**change, 'before': 0x200, 'after': 0x1ff,
                   'time_ps': 62_000_000_000}
    observed = {**VALID, 'min': 0x1ff, 'last': 0x1ff,
                'outside_sram_count': 1, 'first_outside_sp': 0x1ff,
                'first_outside_pc_word': 0x3210,
                'first_outside_time_ps': 62_000_000_000,
                'first_outside_sp_changes': [change, exit_change],
                'checkpoints': [{'sp': 0x1800, 'pc_word': 0x3210,
                                 'time_ps': 50_000_000_000,
                                 'top_word_candidate': None,
                                 'recent_sp_changes': [change]}]}
    assert validate_physical_sp({'physical_sp_samples': observed}, .5) == observed
    for broken in (
        [*observed['first_outside_sp_changes'], {**exit_change, 'after': 0x1fe}],
        [*observed['first_outside_sp_changes'], {**exit_change, 'time_ps': 70_000_000_000}],
        [change] * 33,
        [{**change, 'pc_word_before': True}, exit_change],
        [{**change, 'pc_word_after_instruction': 131072}, exit_change],
        [{**change, 'opcode_word_before': -1}, exit_change],
    ):
        with pytest.raises(SimulIDEError, match='SP'):
            validate_physical_sp({'physical_sp_samples': {
                **observed, 'first_outside_sp_changes': broken}}, .5)
    with pytest.raises(SimulIDEError, match='SP'):
        validate_physical_sp({'physical_sp_samples': {
            **observed, 'checkpoints': [{**observed['checkpoints'][0],
                                        'recent_sp_changes': [{**change, 'before': True}]}]}}, .5)
