"""Fail-closed contract for accepted AVR USART TX writes before terminal decoding."""
import copy

import pytest

from core.emulator.simulide_automation import validate_uart_tx_write_trace
from core.emulator.simulide_controller import SimulIDEError


VALID = {"count": 2, "truncated": False,
         "steps_before_first_write": 12,
         "pre_tx_pc_hotspots": [{"pc_word": 100, "opcode_word": 0x9508, "steps": 9},
                                {"pc_word": 101, "opcode_word": 0x0000, "steps": 3}],
         "pre_tx_flash_bins": [{"word_begin": 0, "steps": 12}],
         "pre_tx_ranked_pcs": [{"pc_word": 100, "steps": 9},
                               {"pc_word": 101, "steps": 3}],
         "events": [
    {"module": "USART0", "byte": ord('A'), "pc_word": 123, "opcode_word": 0x9200,
     "cpu_steps_before_write": 12, "time_ps": 1_000_000},
    {"module": "USART0", "byte": 10, "pc_word": 124, "opcode_word": 0x9200,
     "cpu_steps_before_write": 15, "time_ps": 2_000_000},
]}


def test_accept_early_tx_writes_and_empty_trace():
    assert validate_uart_tx_write_trace({"uart_tx_write_trace": VALID}, .1, 262144) == VALID
    assert validate_uart_tx_write_trace({"uart_tx_write_trace":
                                         {"count": 0, "truncated": False, "events": [],
                                          "steps_before_first_write": 0,
                                          "pre_tx_pc_hotspots": [],
                                          "pre_tx_flash_bins": [],
                                          "pre_tx_ranked_pcs": []}}, .1, 262144)["count"] == 0


@pytest.mark.parametrize("key,value", [
    ("byte", True), ("pc_word", 262144), ("opcode_word", -1),
    ("cpu_steps_before_write", True), ("time_ps", -1),
    ("module", ""), ("time_ps", 100_000_000_001),
])
def test_reject_malformed_event(key, value):
    trace = copy.deepcopy(VALID)
    trace["events"][0][key] = value
    with pytest.raises(SimulIDEError):
        validate_uart_tx_write_trace({"uart_tx_write_trace": trace}, .1, 262144)


def test_reject_inconsistent_startup_hotspots():
    for mutation in ({"steps_before_first_write": 5},
                     {"pre_tx_pc_hotspots": [{"pc_word": 1, "opcode_word": 0,
                                               "steps": 13}]},
                     {"pre_tx_pc_hotspots": []},
                     {"pre_tx_pc_hotspots": [VALID["pre_tx_pc_hotspots"][1],
                                              VALID["pre_tx_pc_hotspots"][0]]},
                     {"pre_tx_flash_bins": [{"word_begin": 1, "steps": 12}]},
                     {"pre_tx_flash_bins": [{"word_begin": 0, "steps": 13}]},
                     {"pre_tx_ranked_pcs": [{"pc_word": 100, "steps": 13}]},
                     {"pre_tx_ranked_pcs": list(reversed(VALID["pre_tx_ranked_pcs"]))}):
        with pytest.raises(SimulIDEError):
            validate_uart_tx_write_trace({"uart_tx_write_trace": {**VALID, **mutation}}, .1, 262144)


def test_reject_missing_truncated_or_unordered():
    for trace in ({"count": 2, "truncated": False, "events": VALID["events"][:1]},
                  {"count": 2, "truncated": True, "events": VALID["events"]},
                  {"count": 2, "truncated": False, "events": list(reversed(VALID["events"]))}):
        with pytest.raises(SimulIDEError):
            validate_uart_tx_write_trace({"uart_tx_write_trace": trace}, .1, 262144)
    with pytest.raises(SimulIDEError):
        validate_uart_tx_write_trace({}, .1, 262144)
