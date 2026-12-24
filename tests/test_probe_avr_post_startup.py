"""A shared post-startup schedule cannot pretend a fixed 25 ms is readiness."""
import copy
import json

import pytest

from tests.test_summarize_simulide_baseline import _fixture
from tools.probe_avr_post_startup import attested_plan, post_startup_plan
from tools.summarize_simulide_baseline import BaselineError, summarize_run


def _measured(tmp_path):
    args, report, path = _fixture(tmp_path)
    for index, side in enumerate(('original', 'reconstructed')):
        times = report[f'serial_{side}_time_ps']
        report['runs'][index]['response']['serial_tx_time_ps_le64_hex'] = (
            b''.join(t.to_bytes(8, 'little') for t in times).hex())
    path.write_text(json.dumps(report))
    measured = summarize_run(**args)
    base = json.loads(args['scenario'].read_text())
    return args, report, path, {'measured': measured, 'report_path': path}, base


def test_shared_plan_uses_both_sides_and_preserves_terminal_and_vcd(tmp_path):
    args, _, _, one, base = _measured(tmp_path)
    frozen = copy.deepcopy(base)
    second = copy.deepcopy(one)
    second['measured']['sides']['reconstructed']['rxen0_time_ps'] = 30_000_000_000
    plan, info = post_startup_plan(base=base, observations=[one, second], marker=b'O',
                                   margin_s=.01, commands=['I6\n', 'G5 S1000\n'],
                                   gap_s=.15, tail_s=.2)
    assert base == frozen
    assert plan['serial']['terminal_id'] == 'term'
    assert plan['channels'] == {'pin': 'pin'} and plan['tolerance_s'] == .00002
    assert info['threshold_ps'] == 30_000_000_000
    assert plan['serial']['inputs'] == [{'time_s': .04, 'text': 'I6\n'},
                                       {'time_s': .19, 'text': 'G5 S1000\n'}]
    assert plan['duration_s'] == .39 and info['equivalence_proven'] is False
    planned, _ = attested_plan(runner=args['runner'], circuit=args['circuit'],
                               original=args['original'], comparisons=[(args['candidate'],
                               args['scenario'], args['manifest'])], base=base, marker=b'O',
                               margin_s=.01, commands=['I6\n'], gap_s=.15, tail_s=.2)
    assert planned['serial']['inputs'][0]['time_s'] > .01


@pytest.mark.parametrize('damage', [
    lambda obs: obs['measured']['sides']['original'].update(rxen0_time_ps=None),
    lambda obs: obs['measured']['sides']['original'].update(decoded_tx_sha256='0' * 64),
    lambda obs: obs['measured'].update(circuit_sha256='0' * 64),
    lambda obs: obs['measured']['schedule']['serial']['inputs'][0].update(time_s=0),
])
def test_missing_identity_or_preinput_readiness_fails_closed(tmp_path, damage):
    _, _, _, obs, base = _measured(tmp_path)
    damage(obs)
    with pytest.raises(BaselineError):
        post_startup_plan(base=base, observations=[obs], marker=b'O', margin_s=.01,
                          commands=['I6\n'], gap_s=.15, tail_s=.2)


def test_marker_absent_or_timestamp_tampered_fails_closed(tmp_path):
    _, report, path, obs, base = _measured(tmp_path)
    with pytest.raises(BaselineError, match='marker'):
        post_startup_plan(base=base, observations=[obs], marker=b'UNOBSERVED',
                          margin_s=.01, commands=['I6\n'], gap_s=.15, tail_s=.2)
    report['serial_reconstructed_time_ps'] = []
    path.write_text(json.dumps(report))
    with pytest.raises(BaselineError, match='timestamps'):
        post_startup_plan(base=base, observations=[obs], marker=b'O', margin_s=.01,
                          commands=['I6\n'], gap_s=.15, tail_s=.2)
