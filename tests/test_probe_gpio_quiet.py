"""Quiet windows must not be confused with missing VCD or wrong initial level."""
import pytest

from tools.probe_gpio_quiet import quiet_window


def test_quiet_window_requires_correct_level_and_no_edge():
    signal = {'unknown': False, 'initial_level': 1, 'edges': [[.03, 0]]}
    assert quiet_window(signal, .05, .10, 0)['observed']
    assert not quiet_window(signal, .05, .10, 1)['observed']
    assert not quiet_window(signal, .02, .10, 0)['observed']
    signal['edges'].append([.08, 1])
    found = quiet_window(signal, .05, .10, 0)
    assert not found['observed'] and found['edges_in_window'] == [[.08, 1]]


@pytest.mark.parametrize('signal', [
    {'unknown': True, 'initial_level': 0, 'edges': []},
    {'unknown': False, 'initial_level': None, 'edges': []},
    {'unknown': False, 'initial_level': 0, 'edges': [[.02, 1], [.01, 0]]},
    {'unknown': False, 'initial_level': 0, 'edges': [[.01, 2]]},
])
def test_quiet_window_rejects_missing_or_invalid_history(signal):
    with pytest.raises(ValueError):
        quiet_window(signal, .05, .10, 0)


def test_quiet_window_rejects_invalid_window():
    with pytest.raises(ValueError):
        quiet_window({'unknown': False, 'initial_level': 0, 'edges': []}, .1, .1, 0)
