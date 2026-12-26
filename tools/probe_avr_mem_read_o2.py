"""Compiler-only, separately built O2 probe of one virtual-memory read helper.

This preserves function semantics and all other source text. A distinct HEX
must still be checked on UART/GPIO, stack and post-ready timing; a speed gain
is not evidence of full firmware equivalence or a product change.
"""
from __future__ import annotations

import re


def optimize_mem_read_source(source: str) -> str:
    pattern = r'FW_NOINLINE uint8_t mem_read\(uint16_t a, uint(?:16|32)_t at\) \{\n(?P<body>.*?)\n\}'
    found = list(re.finditer(pattern, source, re.DOTALL))
    if len(found) != 1 or 'FW_NOINLINE void mem_write(' not in source:
        raise ValueError('Expected one unchanged out-of-line mem_read and mem_write')
    body = found[0].group('body')
    required = ('if (a < 0x20) return r[a];', 'if (a < kRamStart) {',
                'return _SFR_MEM8(a);', 'g_data[a - kRamStart]',
                'g_stack[a - kStackBase]', 'trap(at);')
    if any(body.count(piece) != 1 for piece in required):
        raise ValueError('Virtual-memory read layout changed; no compiler probe built')
    start = found[0].start()
    return (source[:start] + 'FW_NOINLINE __attribute__((optimize("O2")))' +
            source[start + len('FW_NOINLINE'):])
