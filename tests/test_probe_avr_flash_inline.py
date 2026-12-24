"""Inlining is an isolated compiler-layout probe, not a Flash semantics change."""
import shutil
import subprocess
from pathlib import Path

import pytest

from core.analysis.ir_cpp_emitter import _flash_code, emit_cpp
from core.analysis.ir_program import build_ir_program
from tools.probe_avr_flash_inline import inline_flash_read_source


@pytest.mark.parametrize('far', [False, True])
def test_one_token_qualifier_change_preserves_flash_bytes_guards_and_trap(far):
    source = '\n'.join(_flash_code([(0, bytes(range(32))),
                                    (0x4000, b'\xa5\x5a')], far=far)) + '\n'
    modified = inline_flash_read_source(source)
    assert modified == source.replace('FW_NOINLINE uint8_t fw_lpm',
                                      'FW_INLINE uint8_t fw_lpm', 1)
    assert modified.count('trap(at);') == source.count('trap(at);')
    with pytest.raises(ValueError):
        inline_flash_read_source(modified)
    with pytest.raises(ValueError):
        inline_flash_read_source(source + source)
    with pytest.raises(ValueError):
        inline_flash_read_source(source.replace('  trap(at);', '  return 0;'))


def test_real_mega_emitter_flash_lookup_is_recognized_without_other_edits():
    listing = (Path(__file__).parent / 'fixtures/ir_mega_switch.asm').read_text()
    result = emit_cpp(build_ir_program(listing, mcu_type='atmega2560', f_cpu=16_000_000))
    assert result.ok, result.problems
    changed = inline_flash_read_source(result.code)
    assert changed == result.code.replace('FW_NOINLINE uint8_t fw_lpm',
                                          'FW_INLINE uint8_t fw_lpm', 1)


@pytest.mark.skipif(shutil.which('g++') is None, reason='C++ compiler unavailable')
@pytest.mark.parametrize('far', [False, True])
def test_compiled_flash_lookup_inlining_preserves_values_and_traps(tmp_path, far):
    segments = [(0, bytes(range(33))), (0x4000, b'\xa5\x5a')]
    if far:
        segments.append((0x10000, b'\xc3\x3c'))
    source = '\n'.join(_flash_code(segments, far=far)) + '\n'
    changed = inline_flash_read_source(source)
    assert changed != source
    def ns(name, code):
        return f'namespace {name} {{\n' + code + '\n} // namespace\n'
    program = r'''
#include <cstdint>
#include <cstddef>
#define PROGMEM
#define FW_NOINLINE static __attribute__((noinline))
#define FW_INLINE static inline __attribute__((always_inline))
#define pgm_get_far_address(x) reinterpret_cast<uintptr_t>(x)
#define pgm_read_byte_far(x) (*reinterpret_cast<const uint8_t*>(uintptr_t(x)))
#define pgm_read_byte(x) (*reinterpret_cast<const uint8_t*>(x))
[[noreturn]] static void trap(uint32_t at) { throw at; }
'''
    program += ns('old', source) + ns('inlined', changed)
    program += r'''
template<typename F> uint32_t observe(F fn, uint32_t a) {
  try { return fn(a, 0x1234); } catch (uint32_t at) { return 0x10000 + at; }
}
int main() {
  for (uint32_t a = 0; a <= 65535; ++a)
    if (observe(old::fw_lpm, a) != observe(inlined::fw_lpm, a)) return 1;
  for (uint32_t a : {65536U, 65537U, 65538U, 0x20000U, 0xffffffffU})
    if (observe(old::fw_lpm, a) != observe(inlined::fw_lpm, a)) return 2;
  return 0;
}
'''
    program = program.replace('#include <cstddef>', '#include <cstddef>\n#include <initializer_list>')
    path = tmp_path / 'read.cpp'
    path.write_text(program)
    binary = tmp_path / 'read'
    subprocess.run(['g++', '-std=c++14', '-O2', str(path), '-o', str(binary)],
                   check=True, capture_output=True, text=True, timeout=30)
    subprocess.run([str(binary)], check=True, capture_output=True, timeout=30)
