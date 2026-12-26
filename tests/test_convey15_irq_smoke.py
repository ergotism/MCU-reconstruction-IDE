"""The independent same-HEX reference must exercise real IRQ interiors."""
from unittest.mock import patch

import pytest

from core.emulator.simulide_controller import SimulIDEError
from integrations.simulide_sr2.convey15_smoke import run


def _sample():
    return {'flash_size_words': 100, 'bounded_pc_time_windows': {
        'requested': [{'start_s': .03, 'end_s': .045}],
        'windows': [{'index': 0, 'total_steps': 4, 'total_scheduled_cycles': 6,
                     'distinct_pcs': 2, 'other_steps': 0, 'other_scheduled_cycles': 0,
                     'top_pcs': [{'pc_word': 1, 'steps': 3}, {'pc_word': 2, 'steps': 1}],
                     'top_pc_scheduled_cycles': [4, 2],
                     'irq_partition': {'foreground_steps': 2, 'foreground_scheduled_cycles': 3,
                                       'transition_steps': 1, 'transition_scheduled_cycles': 2,
                                       'entries': 1, 'exits': 1,
                                       'irq_interior': [{'name': 'T0_OVF', 'steps': 1,
                                                         'scheduled_cycles': 1}]}}]}}


def _reports():
    return [
        {'report_path': 'same', 'report': {
            'matched_observations': True, 'serial_matched': True,
            'serial_timing': {'matched': True, 'max_delta_ps': 0},
            'serial_original_hex': b'convey15 v2.4.0 G5: speed=1000'.hex(),
            'runs': [{'response': _sample()}, {'response': _sample()}]}},
        {'report_path': 'sweep', 'report': {
            'matched_observations': True,
            'serial_timing': {'matched': True, 'max_delta_ps': 0}}},
    ]


def test_reference_irq_smoke_requires_nonempty_repeatable_partition(tmp_path):
    with patch('integrations.simulide_sr2.convey15_smoke.fixture', return_value=tmp_path / 'circuit'):
        with patch('integrations.simulide_sr2.convey15_smoke.SimulIDEAutomation') as automation:
            automation.return_value.verify.side_effect = _reports()
            result = run(tmp_path, tmp_path / 'runner', tmp_path / 'hex', tmp_path / 'out')
            assert result['same_hex_irq_partition']['irq_interior'][0]['name'] == 'T0_OVF'
            plan = automation.return_value.verify.call_args_list[0].args[5]
            assert plan['pc_time_irq_partition'] is True
            assert plan['pc_time_windows'] == [{'start_s': .03, 'end_s': .045}]
        with patch('integrations.simulide_sr2.convey15_smoke.SimulIDEAutomation') as automation:
            responses = _reports()
            responses[0]['report']['runs'][1]['response']['bounded_pc_time_windows']['windows'][0][
                'irq_partition']['foreground_scheduled_cycles'] = 4
            automation.return_value.verify.side_effect = responses
            with pytest.raises(SimulIDEError, match='IRQ'):
                run(tmp_path, tmp_path / 'runner', tmp_path / 'hex', tmp_path / 'out')
        with patch('integrations.simulide_sr2.convey15_smoke.SimulIDEAutomation') as automation:
            responses = _reports()
            row = responses[0]['report']['runs'][1]['response']['bounded_pc_time_windows']['windows'][0]
            row['irq_partition']['foreground_steps'] = 3
            row['irq_partition']['irq_interior'] = []
            automation.return_value.verify.side_effect = responses
            with pytest.raises(SimulIDEError, match='IRQ'):
                run(tmp_path, tmp_path / 'runner', tmp_path / 'hex', tmp_path / 'out')
