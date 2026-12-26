from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from integrations.simulide_sr2 import branch_decision_smoke as mod


def _result():
    row = {'index': 0, 'total_steps': 10, 'total_scheduled_cycles': 14,
           'distinct_pcs': 2, 'other_steps': 0, 'other_scheduled_cycles': 0,
           'top_pcs': [{'pc_word': 8, 'steps': 8}, {'pc_word': 7, 'steps': 2}],
           'top_pc_scheduled_cycles': [10, 4],
           'irq_partition': {'foreground_steps': 10, 'foreground_scheduled_cycles': 14,
                             'transition_steps': 0, 'transition_scheduled_cycles': 0,
                             'entries': 0, 'exits': 0, 'irq_interior': []},
           'branch_watch': [{'pc_word': 8, 'opcode_word': 0xF409,
                             'taken': 1, 'fallthrough': 7}]}
    reply = {'flash_size_words': 128, 'bounded_pc_time_windows': {
        'requested': [{'start_s': .0022, 'end_s': .0032}], 'branch_words': [8], 'windows': [row]}}
    return {'report': {'matched_observations': True,
                       'runs': [{'response': deepcopy(reply)}, {'response': deepcopy(reply)}]}}


def test_independent_branch_probe_needs_both_paths_and_exact_same_hex(tmp_path, monkeypatch):
    monkeypatch.setattr(mod.subprocess, 'run',
                        lambda *_, **__: SimpleNamespace(stdout='00000010 T branch_decision\n'))
    firmware = tmp_path / 'firmware.hex'
    firmware.write_text(':00000001FF\n')
    args = (tmp_path / 'runner', tmp_path / 'circuit', firmware,
            tmp_path / 'program.elf', tmp_path / 'out')
    with patch.object(mod, 'SimulIDEAutomation') as automation:
        automation.return_value.verify.return_value = _result()
        outcome = mod.run(*args)
        assert outcome['decision']['taken'] == 1
        assert automation.return_value.verify.call_args.args[3:5] == (firmware, firmware)
        changed = _result()
        changed['report']['runs'][1]['response']['bounded_pc_time_windows']['windows'][0][
            'branch_watch'][0].update(taken=2, fallthrough=6)
        automation.return_value.verify.return_value = changed
        with pytest.raises(ValueError, match='not repeatable'):
            mod.run(*args)
        changed = _result()
        changed['report']['runs'][1]['response']['bounded_pc_time_windows']['windows'][0][
            'branch_watch'][0].update(taken=0, fallthrough=8)
        changed['report']['runs'][0]['response']['bounded_pc_time_windows']['windows'][0][
            'branch_watch'][0].update(taken=0, fallthrough=8)
        automation.return_value.verify.return_value = changed
        with pytest.raises(ValueError, match='not observed'):
            mod.run(*args)
