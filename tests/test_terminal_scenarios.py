from copy import deepcopy

import pytest

from integrations.simulide_sr2.terminal_scenarios import scheduled_commands


def test_scheduled_commands_preserves_vcd_tolerance_and_terminal_contract():
    base = {'duration_s': .9, 'tolerance_s': .00002, 'inputs': [],
            'channels': {'mcu-OUT': 'mcu-OUT'},
            'serial': {'terminal_id': 'user-terminal', 'baudrate': 115200,
                       'capture_from_s': .012, 'required_outputs': ['READY'],
                       'inputs': [{'time_s': .25, 'text': 'I6\n'}]}}
    frozen = deepcopy(base)
    scenario = scheduled_commands(base, duration_s=1.25,
                                  commands=[(.25, 'G6 S3\r\n'),
                                            (.5, 'G21 S1200 P2\n'),
                                            (.75, 'I6\n')])
    assert base == frozen
    assert scenario['channels'] == frozen['channels']
    assert scenario['tolerance_s'] == frozen['tolerance_s']
    assert scenario['serial']['terminal_id'] == 'user-terminal'
    assert scenario['serial']['required_outputs'] == ['READY']
    assert [x['text'] for x in scenario['serial']['inputs']] == [
        'G6 S3\r\n', 'G21 S1200 P2\n', 'I6\n']


@pytest.mark.parametrize('commands', [
    [], [(.5, 'G5\n'), (.5, 'G6\n')], [(.25, 'I6')],
    [(.25, 'G5\x00\n')], [(.25, 'тест\n')], [(1.25, 'G5\n')],
])
def test_rejects_invalid_terminal_schedule(commands):
    with pytest.raises(ValueError):
        scheduled_commands({'serial': {'capture_from_s': .01}},
                           duration_s=1.25, commands=commands)
