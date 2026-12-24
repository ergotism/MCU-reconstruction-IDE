"""Bounded hardware RX interrupt observations, not a software-buffer proof."""

import copy

import pytest

from core.emulator.simulide_automation import SimulIDEError, validate_uart_irq_trace


def trace():
    return {"uart_rx_irq_trace": {
        "entry_count": 1, "exit_count": 1, "truncated": False,
        "global_irq_transition_count": 0, "global_irq_transitions": [],
        "final_state": {"pc_word": 0x529, "sreg": 0x80, "ucsr0a": 0x80,
                        "ucsr0b": 0x98, "irq_controller_enabled": True,
                        "rx_irq_pending": False},
        "events": [
            {"name": "mega2560-63-USART0_R", "event": "entry", "vector_word": 0x32,
             "pc_word": 0x32, "time_ps": 250000000000},
            {"name": "mega2560-63-USART0_R", "event": "exit", "vector_word": 0x32,
             "pc_word": 0x529, "time_ps": 250000100000},
        ],
    }}


def test_valid_trace_and_polling_without_rx_interrupts():
    assert validate_uart_irq_trace(trace(), .9, 262144)["exit_count"] == 1
    empty = trace()
    empty["uart_rx_irq_trace"].update(entry_count=0, exit_count=0, events=[])
    assert validate_uart_irq_trace(empty, .9, 262144)["entry_count"] == 0


@pytest.mark.parametrize("key,value", [
    ("entry_count", 0), ("exit_count", 2), ("truncated", True),
])
def test_reject_inconsistent_counts(key, value):
    reply = trace()
    reply["uart_rx_irq_trace"][key] = value
    with pytest.raises(SimulIDEError):
        validate_uart_irq_trace(reply, .9, 262144)


@pytest.mark.parametrize("key,value", [
    ("vector_word", 262144), ("pc_word", -1), ("name", "TIMER0"),
    ("time_ps", 900000000001), ("event", "unknown"),
])
def test_reject_invalid_irq_event(key, value):
    reply = trace()
    reply["uart_rx_irq_trace"]["events"][0][key] = value
    with pytest.raises(SimulIDEError):
        validate_uart_irq_trace(reply, .9, 262144)


@pytest.mark.parametrize("key,value", [
    ("sreg", -1), ("ucsr0a", 256), ("irq_controller_enabled", 1),
    ("rx_irq_pending", 1),
    ("pc_word", 262144),
])
def test_reject_invalid_final_interrupt_state(key, value):
    reply = trace()
    reply["uart_rx_irq_trace"]["final_state"][key] = value
    with pytest.raises(SimulIDEError):
        validate_uart_irq_trace(reply, .9, 262144)


def test_irq_transition_history_must_match_final_state():
    reply = trace()
    irq = reply["uart_rx_irq_trace"]
    irq["global_irq_transition_count"] = 1
    irq["global_irq_transitions"] = [{"pc_word_before": 123, "pc_word_after": 124,
                                      "sreg_i": False, "controller_enabled": False,
                                      "time_ps": 250000200000}]
    with pytest.raises(SimulIDEError):
        validate_uart_irq_trace(reply, .9, 262144)
    irq["final_state"].update(sreg=0, irq_controller_enabled=False)
    assert validate_uart_irq_trace(reply, .9, 262144)["global_irq_transition_count"] == 1


def test_reject_exit_before_entry_and_wrong_vector_pc():
    reply = trace()
    reply["uart_rx_irq_trace"]["events"].reverse()
    with pytest.raises(SimulIDEError):
        validate_uart_irq_trace(reply, .9, 262144)
    reply = copy.deepcopy(trace())
    reply["uart_rx_irq_trace"]["events"][0]["pc_word"] = 0x33
    with pytest.raises(SimulIDEError):
        validate_uart_irq_trace(reply, .9, 262144)
