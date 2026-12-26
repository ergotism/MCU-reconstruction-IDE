from unittest.mock import patch

import pytest

from core.emulator.simulide_controller import SimulIDEError
from integrations.simulide_sr2.pc_cycle_smoke import probe


def _result(repeat=True):
    bounds = [{'start_s': .0022, 'end_s': .0032}]
    def response(steps):
        return {'flash_size_words': 100, 'bounded_pc_time_windows': {
            'requested': bounds, 'windows': [{'index': 0, 'total_steps': steps,
                'total_scheduled_cycles': steps + 1, 'other_steps': 0,
                'other_scheduled_cycles': 0, 'top_pcs': [{'pc_word': 1, 'steps': steps}],
                'top_pc_scheduled_cycles': [steps + 1], 'distinct_pcs': 1,
                'irq_partition': {'foreground_steps': steps,
                                  'foreground_scheduled_cycles': steps + 1,
                                  'transition_steps': 0, 'transition_scheduled_cycles': 0,
                                  'entries': 0, 'exits': 0, 'irq_interior': []}}]}}
    return {'report_path': '/tmp/fixture/report.json', 'report': {'matched_observations': True, 'runs': [
        {'response': response(10), 'request': {'firmware_sha256': 'a' * 64}},
        {'response': response(10 if repeat else 11),
         'request': {'firmware_sha256': 'a' * 64}}]}}


def test_independent_avr_cycle_smoke_requires_repeatable_positive_window(tmp_path):
    with patch('integrations.simulide_sr2.pc_cycle_smoke.SimulIDEAutomation') as automation:
        automation.return_value.verify.return_value = _result()
        result = probe(tmp_path / 'runner', tmp_path / 'circuit', tmp_path / 'fw',
                       tmp_path / 'out', mcu='atmega328p', circ_id='mcu',
                       channel='mcu-PORTB0', source_pin='voltage-outPin')
        plan = automation.return_value.verify.call_args.args[5]
        assert [i['time_s'] for i in plan['inputs']] == [0, .002, .004]
        assert plan['pc_time_irq_partition'] is True
    assert result['irq_partition']['foreground_scheduled_cycles'] == 11
    assert result['same_hex_cycle_histogram_repeatable'] is True
    assert result['equivalence_proven'] is False
    with patch('integrations.simulide_sr2.pc_cycle_smoke.SimulIDEAutomation') as automation:
        incomplete = _result()
        incomplete['report']['runs'][1]['response']['bounded_pc_time_windows']['windows'][0].pop('irq_partition')
        automation.return_value.verify.return_value = incomplete
        with pytest.raises(SimulIDEError, match='IRQ'):
            probe(tmp_path / 'runner', tmp_path / 'circuit', tmp_path / 'fw',
                  tmp_path / 'missing', mcu='atmega328p', circ_id='mcu', channel='mcu-PORTB0')
    with patch('integrations.simulide_sr2.pc_cycle_smoke.SimulIDEAutomation') as automation:
        automation.return_value.verify.return_value = _result(repeat=False)
        with pytest.raises(ValueError, match='not repeatable'):
            probe(tmp_path / 'runner', tmp_path / 'circuit', tmp_path / 'fw',
                  tmp_path / 'out2', mcu='atmega2560', circ_id='mcu', channel='mcu-PORTB0')
