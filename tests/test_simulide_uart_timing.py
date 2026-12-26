"""Opt-in same-byte UART timing is a selected I/O check, not parser timing."""
from copy import deepcopy

import pytest

from core.emulator.simulide_automation import (compare_uart_byte_times,
                                              diagnose_uart_after_boundary, validate_scenario)
from core.emulator.simulide_controller import SimulIDEError


def test_same_index_uart_time_tolerance_is_inclusive_and_bounded():
    observed = compare_uart_byte_times([100, 300, 500], [110, 320, 550], 20e-12)
    assert observed == {'matched': False, 'tolerance_ps': 20, 'compared_bytes': 3,
                        'outside_tolerance_count': 1, 'first_outside_index': 2,
                        'first_outside_delta_ps': 50, 'max_delta_ps': 50}
    assert compare_uart_byte_times([100, 300], [120, 280], 20e-12)['matched']
    for left, right, tolerance in (([], [], .01), ([1], [], .01),
                                   ([1], [True], .01), ([1], [1], float('nan')),
                                   ([1], [1], -1)):
        with pytest.raises(SimulIDEError):
            compare_uart_byte_times(left, right, tolerance)


def test_post_input_diagnostic_never_hides_pre_input_mismatch():
    original = [100, 200, 1_100, 1_200]
    reconstructed = [500, 600, 1_115, 1_230]
    full = compare_uart_byte_times(original, reconstructed, 20e-12)
    subset = diagnose_uart_after_boundary(original, reconstructed, 20e-12, 1000e-12)
    assert full['outside_tolerance_count'] == 3
    assert subset['available'] and subset['compared_bytes'] == 2
    assert subset['outside_tolerance_count'] == 1
    assert subset['excluded_before_count'] == 2
    crossing = diagnose_uart_after_boundary([900, 1100], [1050, 1120], 20e-12, 1000e-12)
    assert crossing['crossing_pairs'] == 1 and crossing['compared_bytes'] == 1
    empty = diagnose_uart_after_boundary([10], [11], 0, 1000e-12)
    assert empty['available'] is False


def test_uart_timing_tolerance_is_explicit_and_validated():
    inventory = {'mcus': [{'CircId': 'mega2560-63', 'id': 'mega2560'}],
                 'components': [{'id': 'term', 'type': 'SerialTerm',
                                 'properties': {'Baudrate': '115200 _Bauds'}}],
                 'nets': [{'pins': ['term-pin0', 'mega2560-63-PORTE0']},
                          {'pins': ['term-pin1', 'mega2560-63-PORTE1']}]}
    base = {'duration_s': 1, 'tolerance_s': .00002, 'inputs': [],
            'channels': {'mcu-TX': 'mcu-TX'},
            'serial': {'terminal_id': 'term', 'baudrate': 115200,
                       'capture_from_s': 0, 'inputs': [{'time_s': .2, 'text': 'I6\n'}]}}
    assert 'timing_tolerance_s' not in validate_scenario(base, inventory, 'mega2560-63')['serial']
    for value in (.00002, 0, 60):
        scenario = deepcopy(base)
        scenario['serial']['timing_tolerance_s'] = value
        assert validate_scenario(scenario, inventory, 'mega2560-63')['serial']['timing_tolerance_s'] == value
    for value in (True, '0.02', -1, 61, float('nan'), float('inf')):
        scenario = deepcopy(base)
        scenario['serial']['timing_tolerance_s'] = value
        with pytest.raises(SimulIDEError, match='timing_tolerance_s'):
            validate_scenario(scenario, inventory, 'mega2560-63')
    scenario = deepcopy(base)
    scenario['serial'].update(timing_tolerance_s=.00002, timing_diagnostic_from_s=.2)
    assert validate_scenario(scenario, inventory, 'mega2560-63')['serial']['timing_diagnostic_from_s'] == .2
    for bad in (True, -1, 1, float('nan')):
        scenario['serial']['timing_diagnostic_from_s'] = bad
        with pytest.raises(SimulIDEError, match='timing_diagnostic_from_s'):
            validate_scenario(scenario, inventory, 'mega2560-63')
    del scenario['serial']['timing_tolerance_s']
    scenario['serial']['timing_diagnostic_from_s'] = .2
    with pytest.raises(SimulIDEError, match='timing_diagnostic_from_s'):
        validate_scenario(scenario, inventory, 'mega2560-63')
