"""Time-window diagnosis is provenance-bound and never claims firmware PASS."""
from copy import deepcopy
import json

from core.emulator.simulide_vcd import read_vcd
from tests.test_summarize_simulide_baseline import _fixture
from tools.diagnose_external_windows import _classify, diagnose, write_diagnostic
from tools.summarize_simulide_baseline import digest, summarize_run


def _vcd(path, events):
    path.write_text('$timescale 1 ms $end\n$scope module logic $end\n'
                    '$var wire 1 ! wire $end\n$upscope $end\n'
                    '$enddefinitions $end\n$dumpvars\n$end\n'
                    + events, encoding='utf-8')


def _pair(tmp_path):
    args, report, report_path = _fixture(tmp_path)
    report['signal_map'] = {'logic.wire': 'logic.wire'}
    report['scenario']['channels'] = {'logic.wire': 'logic.wire'}
    (tmp_path / 'scenario.json').write_text(json.dumps({
        **json.loads((tmp_path / 'scenario.json').read_text()),
        'channels': {'logic.wire': 'logic.wire'}}))
    for side, events, rxen_time in (
        ('original', '#0\n0!\n#5\n1!\n#15\n0!\n#45\n1!\n#60\n0!\n#100\n', 10_000_000_000),
        ('reconstructed', '#0\n0!\n#5\n1!\n#25\n0!\n#45\n1!\n#65\n0!\n#100\n', 40_000_000_000),
    ):
        run = report['runs'][0 if side == 'original' else 1]
        path = tmp_path / f'{side}.vcd'
        _vcd(path, events)
        capture = read_vcd(path)
        report[side] = capture
        run['response']['vcd_sha256'] = digest(path)
        report['uart_rx_enable_' + side]['events'][0]['time_ps'] = rxen_time
    report_path.write_text(json.dumps(report))
    measured = summarize_run(**args)
    return measured, report


def test_windows_separate_readiness_and_post_input_timing(tmp_path):
    measured, report = _pair(tmp_path)
    result = write_diagnostic(measured, report, tmp_path / 'windows.json')
    assert result['status'] == 'diagnostic_only' and result['equivalence_proven'] is False
    windows = result['channels']['logic.wire']['windows']
    assert windows['before_either_rxen0']['classification'] == 'same_ordered_levels_within_tolerance'
    assert windows['readiness_gap']['classification'] == 'same_ordered_levels_timing_shift'
    assert windows['after_first_terminal_input']['classification'] == 'same_ordered_levels_timing_shift'
    assert result['first_rxen0_s']['original'] < result['first_rxen0_s']['reconstructed']
    assert (tmp_path / 'windows.json').is_file()


def test_unpaired_count_and_level_order_are_not_called_timing_shifts():
    a = {'edges': [[.01, 1], [.02, 0]]}
    b = {'edges': [[.01, 1]]}
    assert _classify(a, b, 0, .1, .00002)['classification'] == 'edge_count_differs_unpaired'
    b['edges'].append([.02, 1])
    assert _classify(a, b, 0, .1, .00002)['classification'] == 'level_sequence_differs_unpaired'
    assert _classify(a, b, .03, .1, .00002)['classification'] == 'no_observed_edges'


def test_missing_extra_and_reordered_edges_have_no_false_pass(tmp_path):
    measured, report = _pair(tmp_path)
    result = diagnose(measured, report)
    assert result['channels']['logic.wire']['windows']['both_ready_before_input']['classification'] == 'same_ordered_levels_within_tolerance'
    report = deepcopy(report)
    channel = report['reconstructed']['signals']['logic.wire']
    channel['edges'].append([.080, 1])
    # Changed report without fresh VCD is not attested.
    assert diagnose(measured, report)['status'] == 'not_verified'


def test_stale_report_or_vcd_fails_closed(tmp_path):
    measured, report = _pair(tmp_path)
    for change in (
        lambda m, r: m['schedule']['channels'].update({'other': 'other'}),
        lambda m, r: r['runs'][0]['response'].update(vcd_sha256='0' * 64),
        lambda m, r: r['runs'][0]['response'].update(firmware_sha256='bad'),
        lambda m, r: m['sides']['reconstructed'].update(rxen0_time_ps=51_000_000_000),
        lambda m, r: r.update(signal_map={'not wired': 'not wired'}),
    ):
        m, r = deepcopy((measured, report))
        change(m, r)
        assert diagnose(m, r)['status'] == 'not_verified'
    path = tmp_path / 'original.vcd'
    path.write_text(path.read_text().replace('#60\n0!', '#61\n0!'))
    assert diagnose(measured, report)['status'] == 'not_verified'
