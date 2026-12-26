from copy import deepcopy
from types import SimpleNamespace

from tools import measure_avr_helper_entry_pcs as mod


NM = '\n'.join(f'{2 * (i + 1):08x} t fw::{name}({"unsigned long"})'
               for i, name in enumerate(mod.HELPERS)) + '\n'


def _evidence():
    sha = 'a' * 64
    rows = []
    checked = []
    for firmware in ('original', 'reconstructed'):
        for command in ('I6', 'G5 S1000'):
            row = {'firmware': firmware, 'command': command, 'total_steps': 8,
                   'total_scheduled_cycles': 12, 'other_steps': 0,
                   'other_scheduled_cycles': 0,
                   'top_pcs': [{'pc_word': pc, 'steps': 2} for pc in (1, 2, 3, 4)],
                   'top_pc_scheduled_cycles': [3, 3, 3, 3]}
            rows.append(row)
            checked.append({k: row[k] for k in ('firmware', 'command', 'total_steps',
                                               'total_scheduled_cycles')})
    return ({'status': 'diagnostic_only', 'debug_flash_identical': True,
             'candidate_sha256': sha},
            {'status': 'diagnostic_only', 'candidate_sha256': sha, 'rows': rows},
            {'status': 'diagnostic_only', 'candidate_sha256': sha,
             'candidate_pc_coverage_complete': True, 'rows': checked})


def test_helper_entry_pcs_are_observed_not_exclusive_costs(tmp_path, monkeypatch):
    elf = tmp_path / 'debug.elf'
    elf.write_bytes(b'debug only')
    monkeypatch.setattr(mod.subprocess, 'run', lambda *_, **__: SimpleNamespace(stdout=NM))
    mapping, windows, summary = _evidence()
    found = mod.count_entries(debug_elf=elf, mapping=mapping, windows=windows, summary=summary)
    assert found['status'] == 'diagnostic_only'
    assert found['equivalence_proven'] is False
    assert len(found['rows']) == 2
    assert found['rows'][0]['helper_entry_pc_visits']['pop8'] == {
        'pc_word': 2, 'entry_pc_steps': 2, 'entry_pc_scheduled_cycles': 3}
    for change in (
            lambda m, w, s: m.update(debug_flash_identical=False),
            lambda m, w, s: s.update(candidate_pc_coverage_complete=False),
            lambda m, w, s: w['rows'][3].update(other_steps=1),
            lambda m, w, s: w['rows'][2]['top_pcs'][0].update(pc_word=20),
            lambda m, w, s: w.update(candidate_sha256='b' * 64),
    ):
        m, w, s = deepcopy((mapping, windows, summary))
        change(m, w, s)
        assert mod.count_entries(debug_elf=elf, mapping=m, windows=w, summary=s)['status'] == 'not_verified'
    monkeypatch.setattr(mod.subprocess, 'run', lambda *_, **__: SimpleNamespace(stdout=NM + NM.splitlines()[0] + '\n'))
    assert mod.count_entries(debug_elf=elf, mapping=mapping, windows=windows, summary=summary)['status'] == 'not_verified'
