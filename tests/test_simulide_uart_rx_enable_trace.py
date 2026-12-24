"""Contract for selected AVR receiver-enable transition observations."""
import copy

import pytest

from core.emulator.simulide_automation import validate_uart_rx_enable_trace
from core.emulator.simulide_controller import SimulIDEError


VALID = {"count": 2, "truncated": False, "events": [
    {"module": "USART0", "enabled": True, "control": 0x98,
     "pc_word": 123, "time_ps": 1_000_000},
    {"module": "USART0", "enabled": False, "control": 0x88,
     "pc_word": 124, "time_ps": 2_000_000},
]}


def test_valid_rxen_transitions_and_empty_history():
    assert validate_uart_rx_enable_trace({"uart_rx_enable_trace": VALID}, .1, 262144) == VALID
    empty = {"count": 0, "truncated": False, "events": []}
    assert validate_uart_rx_enable_trace({"uart_rx_enable_trace": empty}, .1, 262144) == empty


@pytest.mark.parametrize("key,value", [
    ("module", ""), ("enabled", 1), ("control", 0x88), ("pc_word", 262144),
    ("time_ps", -1), ("time_ps", 100_000_000_001),
])
def test_invalid_transition_rejected(key, value):
    trace = copy.deepcopy(VALID)
    trace["events"][0][key] = value
    with pytest.raises(SimulIDEError):
        validate_uart_rx_enable_trace({"uart_rx_enable_trace": trace}, .1, 262144)


def test_missing_and_inconsistent_histories_rejected():
    with pytest.raises(SimulIDEError):
        validate_uart_rx_enable_trace({}, .1, 262144)
    for mutation in ({"count": 1}, {"truncated": True},
                     {"events": list(reversed(VALID["events"]))}):
        with pytest.raises(SimulIDEError):
            validate_uart_rx_enable_trace({"uart_rx_enable_trace": {**VALID, **mutation}}, .1, 262144)
