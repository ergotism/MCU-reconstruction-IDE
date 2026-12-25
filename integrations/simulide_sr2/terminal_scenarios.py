"""Build scheduled user-terminal input scenarios without choosing MCU pins.

The caller provides a circuit-specific validated base plan and the actual
strings/time stamps. This only changes the schedule; it cannot relax VCD
channels, tolerance, terminal wiring or required outputs.
"""
from __future__ import annotations

from copy import deepcopy
from math import isfinite
from numbers import Real


def scheduled_commands(base: dict, *, duration_s: float,
                       commands: list[tuple[float, str]]) -> dict:
    if not isinstance(duration_s, Real) or not isfinite(duration_s) or duration_s <= 0 or not commands:
        raise ValueError('Positive duration and at least one terminal command required')
    scenario = deepcopy(base)
    serial = scenario['serial']
    capture = serial.get('capture_from_s', 0)
    previous = -1.0
    events = []
    for when, text in commands:
        if (not isinstance(when, Real) or not isfinite(when) or
                not capture <= when < duration_s or
                when <= previous or not isinstance(text, str) or
                not text or not text.isascii() or len(text) > 256 or
                any(ord(ch) < 32 and ch not in '\r\n' for ch in text) or
                not text.endswith(('\n', '\r'))):
            raise ValueError('Ordered ASCII terminal lines inside capture window required')
        events.append({'time_s': when, 'text': text})
        previous = when
    serial['inputs'] = events
    scenario['duration_s'] = duration_s
    return scenario
