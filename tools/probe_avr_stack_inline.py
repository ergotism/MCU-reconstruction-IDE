"""Experimental compiler-only virtual PUSH/POP inlining, never product default.

The storage, SP update order, interrupt protection, bounds and fallbacks stay
unchanged; only two function qualifiers change. A distinct compiled HEX still
requires independent I/O, physical stack and timing checks before any adoption.
"""
from __future__ import annotations

import re


def optimize_return_pop_source(source: str) -> str:
    """Experiment with O2 on the single out-of-line 24-bit return pop only.

    Refuse non-Mega layouts, unexpected bodies and repeated transformations.
    Even a measured speed change would include compiler/code-layout effects.
    """
    pattern = (r'FW_NOINLINE uint32_t pop24\(uint32_t at\) \{\n'
               r'(?P<body>.*?)\n\}')
    matches = list(re.finditer(pattern, source, re.DOTALL))
    if len(matches) != 1 or 'FW_NOINLINE void push24(uint32_t v, uint32_t at)' not in source:
        raise ValueError('Expected one unchanged 24-bit return-stack layout')
    body = matches[0].group('body')
    expected = ('  const uint8_t top = pop8(at);\n'
                '  const uint8_t hi = pop8(at);\n'
                '  const uint8_t lo = pop8(at);\n'
                '  return ((uint32_t)top << 16) | ((uint16_t)hi << 8) | lo;')
    if body != expected:
        raise ValueError('Expected exact generated pop24 body; no experiment built')
    start = matches[0].start()
    return (source[:start] + 'FW_NOINLINE __attribute__((optimize("O2")))' +
            source[start + len('FW_NOINLINE'):])


def optimize_virtual_stack_source(source: str) -> str:
    """Try GCC O2 on two out-of-line stack helpers; do not inline call sites.

    This is a compiler-only size-bounded hypothesis, not a proven optimization:
    the resulting image needs independent full I/O and timing observation.
    """
    modified = source
    for name, signature in (('push8', 'void push8(uint8_t v, uint'),
                            ('pop8', 'uint8_t pop8(uint')):
        matches = list(re.finditer(r'FW_NOINLINE ' + re.escape(signature) +
                                   r'(?:16|32)_t at\) \{\n(?P<body>.*?)\n\}', modified, re.DOTALL))
        if len(matches) != 1:
            raise ValueError(f'Expected one unchanged generated {name} body')
        body = matches[0].group('body')
        required = ('vsp_set(', 'kStackBase', 'kStackSize',
                    'mem_write(p, v, at)' if name == 'push8' else 'mem_read(p, at)')
        if any(part not in body for part in required):
            raise ValueError(f'Virtual {name} semantics changed; no experiment built')
        start = matches[0].start()
        modified = (modified[:start] +
                    'FW_NOINLINE __attribute__((optimize("O2")))' +
                    modified[start + len('FW_NOINLINE'):])
    return modified


def inline_virtual_stack_source(source: str, *, names: tuple[str, ...] = ('push8', 'pop8')) -> str:
    if not names or len(set(names)) != len(names) or set(names) - {'push8', 'pop8'}:
        raise ValueError('Select one or both known virtual stack helpers')
    modified = source
    for name, signature in (('push8', 'void push8(uint8_t v, uint'),
                            ('pop8', 'uint8_t pop8(uint')):
        if name not in names:
            continue
        matches = list(re.finditer(r'FW_NOINLINE ' + re.escape(signature) +
                                   r'(?:16|32)_t at\) \{\n(?P<body>.*?)\n\}', modified, re.DOTALL))
        if len(matches) != 1:
            raise ValueError(f'Expected one unchanged generated {name} body')
        body = matches[0].group('body')
        required = ('vsp_set(', 'kStackBase', 'kStackSize',
                    'mem_write(p, v, at)' if name == 'push8' else 'mem_read(p, at)')
        if any(part not in body for part in required):
            raise ValueError(f'Virtual {name} semantics changed; no experiment built')
        pos = matches[0].start()
        modified = modified[:pos] + 'FW_INLINE' + modified[pos + len('FW_NOINLINE'):]
    if modified == source:
        raise ValueError('No virtual stack inlining applied')
    return modified
