"""Selected AVR indirect data decoder trace: exact bounded contract."""
from copy import deepcopy

import pytest

from core.emulator.simulide_controller import SimulIDEError
from core.emulator.simulide_indirect_trace import validate_indirect_data_trace


def _reply():
    return {'flash_size_words': 1000,
            'physical_sp_samples': {'ram_start': 0x200, 'ram_end': 0x21FF},
            'uart_rx_enable_trace': {'steps_before_first_usart0_enable': 20},
            'indirect_data_pre_rxen_trace': {
                'count': 3, 'reads': 1, 'writes': 2, 'events_truncated': False,
                'rxen0_seen': True, 'scope': 'decoder only',
                'region_counts': {'register-or-io': 1, 'sram': 2, 'outside-data-space': 0},
                'events': [
                    {'pc_word': 10, 'opcode_word': 0x920D, 'address': 0x200,
                     'pointer': 'X', 'access': 'write', 'cpu_steps_before_access': 4, 'time_ps': 1000},
                    {'pc_word': 10, 'opcode_word': 0x920D, 'address': 0x201,
                     'pointer': 'X', 'access': 'write', 'cpu_steps_before_access': 5, 'time_ps': 2000},
                    {'pc_word': 11, 'opcode_word': 0x8008, 'address': 0x60,
                     'pointer': 'Y', 'access': 'read', 'cpu_steps_before_access': 6, 'time_ps': 3000}],
                'top_pc_addresses': [
                    {'pc_word': 10, 'count': 2, 'min_address': 0x200, 'max_address': 0x201},
                    {'pc_word': 11, 'count': 1, 'min_address': 0x60, 'max_address': 0x60}]}}


def test_valid_observation_and_empty_pre_rxen_window():
    reply = _reply()
    assert validate_indirect_data_trace(reply, .1) == reply['indirect_data_pre_rxen_trace']
    empty = deepcopy(reply)
    t = empty['indirect_data_pre_rxen_trace']
    t.update(count=0, reads=0, writes=0, events=[], top_pc_addresses=[],
             region_counts={k: 0 for k in t['region_counts']})
    assert validate_indirect_data_trace(empty, .1) == t


@pytest.mark.parametrize('field,value', [
    ('pc_word', 1000), ('opcode_word', 0x9200), ('pointer', 'Z'),
    ('access', 'read'), ('address', 65536), ('time_ps', -1),
    ('cpu_steps_before_access', 25),
])
def test_invalid_decoder_event_refused(field, value):
    reply = _reply()
    reply['indirect_data_pre_rxen_trace']['events'][0][field] = value
    with pytest.raises(SimulIDEError):
        validate_indirect_data_trace(reply, .1)


def test_count_window_and_rank_mismatch_refused():
    for edit in (
        lambda r: r['indirect_data_pre_rxen_trace'].update(writes=3),
        lambda r: r['indirect_data_pre_rxen_trace'].update(events_truncated=True),
        lambda r: r['indirect_data_pre_rxen_trace'].update(rxen0_seen=False),
        lambda r: r['indirect_data_pre_rxen_trace']['region_counts'].update(sram=1),
        lambda r: r['indirect_data_pre_rxen_trace']['top_pc_addresses'][0].update(min_address=0x202),
        lambda r: r['indirect_data_pre_rxen_trace']['top_pc_addresses'][1].update(count=2),
        lambda r: r['indirect_data_pre_rxen_trace']['events'].reverse(),
    ):
        reply = _reply()
        edit(reply)
        with pytest.raises(SimulIDEError):
            validate_indirect_data_trace(reply, .1)
