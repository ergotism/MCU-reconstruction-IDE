"""Fail-closed contract for bounded hardware UART receiver observations."""
import pytest

from core.emulator.simulide_automation import validate_uart_rx_trace
from core.emulator.simulide_controller import SimulIDEError


EVENTS = [
    {"module": "USART0-rx", "event": "decoded", "byte": ord('G'),
     "pending": 1, "overrun": False, "time_ps": 90_000_000},
    {"module": "USART0-rx", "event": "decoded", "byte": ord('5'),
     "pending": 2, "overrun": False, "time_ps": 180_000_000},
    {"module": "USART0-rx", "event": "decoded", "byte": ord(' '),
     "pending": 3, "overrun": True, "time_ps": 270_000_000},
    {"module": "USART0-rx", "event": "read", "byte": ord('G'),
     "pending": 2, "overrun": False, "time_ps": 300_000_000},
]
VALID = {"decoded_count": 3, "read_count": 1, "overrun_count": 1,
         "truncated": False, "events": EVENTS, "scope": "receiver FIFO only"}


def test_rx_events_distinguish_decode_read_and_fifo_overrun():
    assert validate_uart_rx_trace({"uart_rx_trace": VALID}, .001) == VALID


@pytest.mark.parametrize("mutation", [
    {"decoded_count": 2}, {"read_count": 2}, {"overrun_count": 0},
    {"truncated": True}, {"events": EVENTS[:2]},
    {"events": [{**EVENTS[0], "time_ps": 400_000_000}, *EVENTS[1:]]},
    {"events": [{**EVENTS[0], "byte": True}, *EVENTS[1:]]},
    {"events": [{**EVENTS[0], "overrun": True, "event": "read"}, *EVENTS[1:]]},
    {"events": [{**EVENTS[0], "time_ps": 2_000_000_000}, *EVENTS[1:]]},
])
def test_rx_trace_rejects_inconsistent_attestation(mutation):
    with pytest.raises(SimulIDEError, match="UART RX"):
        validate_uart_rx_trace({"uart_rx_trace": {**VALID, **mutation}}, .001)


def test_missing_trace_is_not_a_success():
    with pytest.raises(SimulIDEError, match="UART RX"):
        validate_uart_rx_trace({}, .001)
