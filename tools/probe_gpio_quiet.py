"""Check an explicitly selected digital output remains at one level in a window.

This is a pure observation helper. The caller must separately attest the VCD,
firmware identities, terminal input/response and readiness before using it.
"""
from __future__ import annotations

import math


def quiet_window(signal: dict, start: float, end: float, expected_level: int) -> dict:
    if (type(start) not in (int, float) or type(end) not in (int, float) or
            not math.isfinite(start) or not math.isfinite(end) or
            start < 0 or end <= start or type(expected_level) is not int or
            expected_level not in (0, 1)):
        raise ValueError('Finite ordered observation window and explicit digital level required')
    if (signal.get('unknown') or type(signal.get('initial_level')) is not int or
            signal['initial_level'] not in (0, 1) or not isinstance(signal.get('edges'), list)):
        raise ValueError('Selected signal has unknown or missing digital history')
    prior = signal['initial_level']
    active = []
    previous_time = -1.0
    for item in signal['edges']:
        if (not isinstance(item, (tuple, list)) or len(item) != 2 or
                type(item[0]) not in (int, float) or not math.isfinite(item[0]) or
                item[0] < previous_time or type(item[1]) is not int or item[1] not in (0, 1)):
            raise ValueError('Malformed or unordered digital history')
        time, value = item
        previous_time = time
        if time < start:
            prior = value
        elif time < end:
            active.append([time, value])
    return {'observed': prior == expected_level and not active,
            'level_at_start': prior, 'expected_level': expected_level,
            'edges_in_window': active, 'start_s': start, 'end_s': end}
