"""Decoder delivery is a prerequisite for claims about tested commands."""

from core.emulator.simulide_automation import summarize_uart_rx_delivery


INPUTS = [{"time_s": .025, "text": "I6\n"}, {"time_s": .05, "text": "G5 S1000\n"}]


def _trace(data, *, truncated=False):
    return {"events": [{"module": "mega2560-63-USART0Rx", "event": "decoded", "byte": value}
                       for value in data], "truncated": truncated}


def test_complete_selected_uart0_history():
    result = summarize_uart_rx_delivery(_trace(b"I6\nG5 S1000\n"), INPUTS)
    assert result["complete"] is True
    assert result["expected_count"] == result["decoded_observed_count"] == 12


def test_same_late_command_does_not_hide_early_missing_input():
    result = summarize_uart_rx_delivery(_trace(b"G5 S1000\n"), INPUTS)
    assert result["complete"] is False
    assert result["expected_count"] == 12
    assert result["decoded_observed_count"] == 9


def test_truncated_or_different_usart_is_not_attestation():
    assert summarize_uart_rx_delivery(_trace(b"I6\n", truncated=True), INPUTS)["complete"] is None
    trace = _trace(b"I6\nG5 S1000\n")
    trace["events"][0]["module"] = "mega2560-63-USART1Rx"
    assert summarize_uart_rx_delivery(trace, INPUTS)["complete"] is False
