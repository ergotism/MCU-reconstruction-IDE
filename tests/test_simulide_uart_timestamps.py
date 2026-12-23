"""Timestamp format and fail-closed attestation for managed UART capture."""
import pytest

from core.emulator.simulide_automation import decode_uart_times
from core.emulator.simulide_controller import SimulIDEError


def _reply(*times):
    return {"serial_tx_time_ps_le64_hex": b"".join(t.to_bytes(8, "little") for t in times).hex()}


def test_byte_aligned_simulated_ps_and_repeated_times():
    assert decode_uart_times(_reply(250_000_000_000, 250_000_000_000,
                                    250_090_000_000), 3, .5, .25) == [
                                        250_000_000_000, 250_000_000_000, 250_090_000_000]


@pytest.mark.parametrize("reply,count,duration,capture", [
    ({}, 1, .5, 0), (_reply(1), 2, .5, 0),
    ({"serial_tx_time_ps_le64_hex": "not-hex!"}, 1, .5, 0),
    ({"serial_tx_time_ps_le64_hex": "  " + "00" * 7}, 1, .5, 0),
    (_reply(200, 100), 2, .5, 0),
    (_reply(500_000_000_001), 1, .5, 0),
    (_reply(10), 1, .5, .25),
])
def test_invalid_timestamp_capture_is_rejected(reply, count, duration, capture):
    with pytest.raises(SimulIDEError, match="UART|метк"):
        decode_uart_times(reply, count, duration, capture)
