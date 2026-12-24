"""Execute unchanged and reordered generated mem_write on every 16-bit address.

This checks the two C++ branch implementations with real side effects; it is
not a timed AVR/peripheral equivalence proof. A host C++ compiler is optional.
"""
import re
import shutil
import subprocess

import pytest

from core.analysis.ir_cpp_runtime import core_runtime
from tools.probe_avr_memory_fastpath import reordered_source, restore_legacy_source


_FUNCTION = re.compile(r'FW_NOINLINE void mem_write\(.*?\n\}', re.DOTALL)


def _variant(namespace, source, *, start, size, stack_base, stack_size, fast_store=False):
    function = _FUNCTION.search(source)
    assert function
    return f'''
namespace {namespace} {{
constexpr uint16_t kRamStart = {start}, kDataSize = {size};
constexpr uint16_t kStackBase = {stack_base}, kStackSize = {stack_size};
uint8_t r[32] = {{}};
uint8_t sfr[0x1000] = {{}};
uint8_t g_data[kDataSize] = {{}};
uint8_t g_stack[kStackSize] = {{}};
uint8_t sr = 0, sreg_i = 0, g_rampz = 0, g_eind = 0;
uint16_t vsp = 0x1234;
uint32_t trap_count = 0, trap_at = 0, sp_writes = 0, sreg_writes = 0;
void vsp_set(uint16_t value) {{ ++sp_writes; vsp = value; }}
void sreg_set(uint8_t value) {{ ++sreg_writes; sr = value & 0x7f; sreg_i = value & 0x80; }}
void trap(uint32_t at) {{ ++trap_count; trap_at = at; }}
#define _SFR_MEM8(a) sfr[(a)]
#define FW_NOINLINE
{function.group()}
void copy_st(uint16_t p, uint8_t v, uint32_t at) {{
    {'if (p >= kRamStart && (uint16_t)(p - kRamStart) < kDataSize) g_data[p - kRamStart] = v; else ' if fast_store else ''}mem_write(p, v, at);
}}
#undef _SFR_MEM8
#undef FW_NOINLINE
}}
'''


def _check_pair(old, new):
    pairs = ', '.join(f'{old}::{field} == {new}::{field}' for field in
                      ('sr', 'sreg_i', 'vsp', 'g_rampz', 'g_eind', 'trap_count',
                       'trap_at', 'sp_writes', 'sreg_writes'))
    arrays = ' && '.join(f'!memcmp({old}::{field}, {new}::{field}, sizeof({old}::{field}))'
                         for field in ('r', 'sfr', 'g_data', 'g_stack'))
    return f'''
for (unsigned address = 0; address <= 0xffff; ++address) {{
    for (unsigned value : {{0U, 0x80U, 0xffU}}) {{
        {old}::mem_write(uint16_t(address), uint8_t(value), 0x1234);
        {new}::mem_write(uint16_t(address), uint8_t(value), 0x1234);
        if (!({pairs} && {arrays})) return 1;
        {old}::copy_st(uint16_t(address), uint8_t(value ^ 0x3c), 0x5678);
        {new}::copy_st(uint16_t(address), uint8_t(value ^ 0x3c), 0x5678);
        if (!({pairs} && {arrays})) return 2;
    }}
}}
'''


@pytest.mark.skipif(shutil.which('g++') is None, reason='Host C++ compiler unavailable')
def test_original_and_fast_path_cpp_have_identical_effects_for_all_addresses(tmp_path):
    cases = [(False, False, 0x100, 1024, 0x800, 256),
             (False, False, 0x100, 1280, 0x800, 256),
             (True, True, 0x200, 4096, 0x1e00, 1024),
             (True, True, 0x200, 5120, 0x1e00, 1024)]
    parts = ['#include <cstdint>\n#include <cstring>\n#include <initializer_list>\n']
    checks = []
    for index, (far, wide, start, size, stack_base, stack_size) in enumerate(cases):
        changed = core_runtime('', far, wide)
        original = restore_legacy_source(changed)
        assert reordered_source(original) == changed
        old, new = f'old_{index}', f'new_{index}'
        parts.append(_variant(old, original, start=start, size=size,
                              stack_base=stack_base, stack_size=stack_size))
        parts.append(_variant(new, changed, start=start, size=size,
                              stack_base=stack_base, stack_size=stack_size,
                              fast_store=True))
        checks.append(_check_pair(old, new))
    source = tmp_path / 'probe.cpp'
    source.write_text(''.join(parts) + 'int main() {\n' + ''.join(checks) + 'return 0;\n}\n')
    binary = tmp_path / 'probe'
    subprocess.run(['g++', '-std=c++14', '-O2', str(source), '-o', str(binary)],
                   check=True, capture_output=True, text=True, timeout=30)
    subprocess.run([str(binary)], check=True, capture_output=True, timeout=30)
