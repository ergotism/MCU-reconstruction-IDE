"""Locate one explicit UART response fragment inside an attested command window.

The caller must first attest the complete serial timestamp trace to its HEX,
runner, circuit and input schedule. A fragment's time is an observed TX
boundary, not application parser entry or a complete response comparison.
"""
from __future__ import annotations


def response_window(raw: bytes, times_ps: list[int], fragment: bytes,
                    start_ps: int, end_ps: int) -> dict:
    if (not isinstance(raw, bytes) or not isinstance(fragment, bytes) or not fragment or
            not isinstance(times_ps, list) or len(raw) != len(times_ps) or
            type(start_ps) is not int or type(end_ps) is not int or
            not 0 <= start_ps < end_ps or
            any(type(t) is not int or t < 0 for t in times_ps) or
            times_ps != sorted(times_ps)):
        raise ValueError('Attested monotonic serial bytes/timestamps and response window required')
    positions = [i for i in range(len(raw) - len(fragment) + 1)
                 if raw[i:i + len(fragment)] == fragment and
                 start_ps < times_ps[i] <= times_ps[i + len(fragment) - 1] < end_ps]
    if len(positions) != 1:
        raise ValueError(f'Expected one selected response in command window, found {len(positions)}')
    i = positions[0]
    return {'start_ps': times_ps[i], 'end_ps': times_ps[i + len(fragment) - 1],
            'fragment_hex': fragment.hex()}
