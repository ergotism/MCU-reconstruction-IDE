"""Preflight only: no Qt and no claim that Mega simulation ran."""
from pathlib import Path
from integrations.simulide_sr2.mega_smoke import MCU, SOURCE, fixture
from core.emulator.simulide_inspector import inspect_circuit


def test_mega_fixture_disconnects_pd2_from_old_tunnel(tmp_path):
    source = Path(__file__).resolve().parents[1] / '.cache/simulide-sr2'
    if not (source / 'resources/data/arduino/Mega/Mega.sim1').is_file():
        import pytest
        pytest.skip('Pinned SR2 checkout required for preflight')
    scheme = fixture(source, tmp_path)
    info = inspect_circuit(scheme)
    net = next(n for n in info['nets'] if f'{MCU}-PORTD2' in n['pins'])
    assert f'{SOURCE}-outPin' in net['pins']
    assert 'Tunnel-68-pin' not in net['pins']
