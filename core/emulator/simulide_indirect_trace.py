"""Fail-closed contract for selected AVR indirect data-space observations.

These are decoder addresses before GET_RAM/SET_RAM, not values from memory,
not direct LDS/STS, not an application's dynamic I/O contract or proof of time.
"""
from __future__ import annotations

import math

from core.emulator.simulide_controller import SimulIDEError


def _integer(value: object, low: int, high: int) -> bool:
    return type(value) in (int, float) and math.isfinite(value) and int(value) == value and low <= value <= high


def _opcode(word: int) -> tuple[str, str] | None:
    indirect = word & 0xFE0F
    for pair, read, write in (
        ('X', (0x900C, 0x900D, 0x900E), (0x920C, 0x920D, 0x920E)),
        ('Y', (0x9009, 0x900A), (0x9209, 0x920A)),
        ('Z', (0x9001, 0x9002), (0x9201, 0x9202)),
    ):
        if indirect in read:
            return pair, 'read'
        if indirect in write:
            return pair, 'write'
    displacement = word & 0xD008
    if displacement in (0x8000, 0x8008, 0xA000, 0xA008):
        return ('Y' if word & 0x0008 else 'Z', 'write' if word & 0x0200 else 'read')
    return None


def validate_indirect_data_trace(reply: dict, duration_s: float) -> dict:
    trace = reply.get('indirect_data_pre_rxen_trace')
    flash = reply.get('flash_size_words')
    ram = reply.get('physical_sp_samples', {})
    start, end = ram.get('ram_start'), ram.get('ram_end')
    if (not isinstance(trace, dict) or not isinstance(trace.get('events'), list) or
            not isinstance(trace.get('top_pc_addresses'), list) or
            not _integer(flash, 1, 1_048_576) or
            type(start) is not int or type(end) is not int or not 0 < start <= end <= 65535 or
            not isinstance(duration_s, (int, float)) or not math.isfinite(duration_s) or duration_s <= 0):
        raise SimulIDEError('Indirect data trace or selected AVR bounds unavailable')
    count, reads, writes = (trace.get(k) for k in ('count', 'reads', 'writes'))
    events, ranked = trace['events'], trace['top_pc_addresses']
    region = trace.get('region_counts')
    if (not all(_integer(value, 0, 1e9) for value in (count, reads, writes)) or
            reads + writes != count or len(events) != min(96, count) or
            type(trace.get('events_truncated')) is not bool or
            trace['events_truncated'] != (count > 96) or len(ranked) > 64 or
            type(trace.get('rxen0_seen')) is not bool or
            not isinstance(trace.get('scope'), str) or
            not isinstance(region, dict) or
            set(region) != {'register-or-io', 'sram', 'outside-data-space'} or
            not all(_integer(value, 0, count) for value in region.values()) or
            sum(region.values()) != count):
        raise SimulIDEError('Indirect data trace counts or bounded history disagree')
    rxen = reply.get('uart_rx_enable_trace', {})
    steps = rxen.get('steps_before_first_usart0_enable')
    if trace['rxen0_seen'] != (steps is not None):
        raise SimulIDEError('Indirect trace window and RXEN0 transition disagree')
    if steps is not None and not _integer(steps, 0, 1e12):
        raise SimulIDEError('Invalid RXEN0 step boundary for indirect trace')
    previous_time = previous_step = -1
    sampled_region = {'register-or-io': 0, 'sram': 0, 'outside-data-space': 0}
    observed = {}
    for event in events:
        if not isinstance(event, dict) or set(event) != {
                'pc_word', 'opcode_word', 'address', 'pointer', 'access',
                'cpu_steps_before_access', 'time_ps'}:
            raise SimulIDEError('Malformed indirect data event')
        pc, opcode, addr = event['pc_word'], event['opcode_word'], event['address']
        when, step = event['time_ps'], event['cpu_steps_before_access']
        if (type(pc) is not int or not 0 <= pc < flash or
                type(opcode) is not int or not 0 <= opcode <= 65535 or
                type(addr) is not int or not 0 <= addr <= 65535 or
                _opcode(opcode) != (event['pointer'], event['access']) or
                not _integer(when, max(0, previous_time), math.ceil(duration_s * 1e12)) or
                not _integer(step, max(0, previous_step), 1e12) or
                (steps is not None and step > steps)):
            raise SimulIDEError('Invalid indirect opcode, PC, address or observation time')
        previous_time, previous_step = when, step
        observed[pc] = observed.get(pc, 0) + 1
        key = 'register-or-io' if addr < start else 'sram' if addr <= end else 'outside-data-space'
        sampled_region[key] += 1
    if any(sampled_region[key] > region[key] for key in region):
        raise SimulIDEError('Indirect data sample contradicts region totals')
    previous_rank = None
    seen = set()
    total = 0
    for point in ranked:
        if not isinstance(point, dict) or set(point) != {'pc_word', 'count', 'min_address', 'max_address'}:
            raise SimulIDEError('Malformed indirect data PC histogram')
        pc, hits = point['pc_word'], point['count']
        bounds = point['min_address'], point['max_address']
        if (type(pc) is not int or not 0 <= pc < flash or pc in seen or
                not _integer(hits, 1, count) or not all(type(x) is int and 0 <= x <= 65535 for x in bounds) or
                bounds[0] > bounds[1] or
                (previous_rank is not None and (-hits, pc) < previous_rank) or
                observed.get(pc, 0) > hits or
                any(not bounds[0] <= e['address'] <= bounds[1] for e in events if e['pc_word'] == pc)):
            raise SimulIDEError('Inconsistent indirect data PC/address histogram')
        total += hits
        previous_rank = (-hits, pc)
        seen.add(pc)
    if total > count or (count > 0 and not ranked) or (len(ranked) < 64 and total != count):
        raise SimulIDEError('Incomplete indirect PC ranking without declared truncation')
    return trace
