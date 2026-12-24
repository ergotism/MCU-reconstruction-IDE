"""Compile and execute original vs diagnostic block against a small state model."""
import shutil
import subprocess

import pytest

from tests.test_probe_avr_copy_block import _source
from tools.probe_avr_copy_block import direct_copy_block_source


@pytest.mark.parametrize('far', [False, True])
def test_compiled_block_preserves_register_memory_flags_and_fallback(tmp_path, far):
    if not shutil.which('g++'):
        pytest.skip('g++ unavailable')
    source, original = _source(far)
    optimized = direct_copy_block_source(source)
    body = optimized[len(source) - len(original):]
    # Instrument the direct store in the host model only; production source
    # still writes volatile g_data directly.
    body = body.replace('g_data[block_x - kRamStart] =', "event('W'); g_data[block_x - kRamStart] =")
    bits = 32 if far else 16
    # This is a stand-in for generated firmware state, not a CPU-cycle or ISR
    # simulator. It tests path decisions, call order and post-state exhaustively
    # over the small Flash fixture and its SRAM/I-O edges.
    cpp = '''#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#define PROGMEM
#define pgm_get_far_address(name) ((uintptr_t)(name))
#define pgm_read_byte_far(p) read_ptr((const uint8_t*)(uintptr_t)(p))
#define pgm_read_byte(p) read_ptr((const uint8_t*)(p))
static const uint8_t flash_0000[] = {1, 165, 3};
static const uint8_t flash_4000[] = {145};
static const uint16_t kRamStart = 0x200, kDataSize = 4;
static uint8_t r[32], sr, SREG, g_data[4], io;
static uint16_t x, z; static uint32_t farz;
static char trace[16]; static int pos;
static void event(char c) { trace[pos++] = c; }
static uint8_t read_ptr(const uint8_t* p) { event('R'); return *p; }
static uint16_t pair(int index) { return index == 26 ? x : z; }
static void set_pair(int index, uint16_t value) { if(index == 26) x=value; else z=value; }
[[maybe_unused]] static uint32_t far_z() { return farz; }
[[maybe_unused]] static void set_far_z(uint32_t value) { farz=value; }
static uint8_t fw_lpm(uint32_t at, uint32_t) {
  event('R');
  if(at < 3) return flash_0000[at];
  if(at == 0x4000) return flash_4000[0];
  throw std::runtime_error("flash trap");
}
static void mem_write(uint16_t at, uint8_t value, uint16_t) {
  event('W');
  if(at >= kRamStart && at-kRamStart < kDataSize) g_data[at-kRamStart]=value;
  else if (at == 0x20) io=value;
  else throw std::runtime_error("memory trap");
}
static void reset(uint32_t a, uint16_t b, bool irq) {
  memset(r, 0x72, sizeof r); memset(g_data, 0x33, sizeof g_data);
  memset(trace, 0, sizeof trace); pos=0; x=b; z=a; farz=a; sr=0x25;
  SREG=irq ? 0x80 : 0; io=0x41;
}
struct Snapshot { uint8_t regs[32], data[4], sr, sreg, io;
  uint16_t x, z; uint32_t farz; char trace[16]; int error;
};
static Snapshot capture(int error) {
  Snapshot s{}; memcpy(s.regs,r,sizeof r); memcpy(s.data,g_data,sizeof g_data);
  s.sr=sr; s.sreg=SREG; s.io=io; s.x=x; s.z=z; s.farz=farz;
  memcpy(s.trace,trace,sizeof trace); s.error=error; return s;
}
static Snapshot original(uint32_t a, uint16_t b, bool irq) {
  reset(a,b,irq); int error=0;
  try { ORIGINAL } catch (...) { error=1; }
  return capture(error);
}
static Snapshot candidate(uint32_t a, uint16_t b, bool irq) {
  reset(a,b,irq); int error=0;
  try { CANDIDATE } catch (...) { error=1; }
  return capture(error);
}
int main() {
  for (uint32_t a: {0u,1u,2u,3u,0x4000u,0x4001u})
    for (uint16_t b: {0x20,0x1ff,0x200,0x201,0x203,0x204,0xffff})
      for (bool irq: {false,true}) {
        auto before=original(a,b,irq), after=candidate(a,b,irq);
        if(memcmp(&before,&after,sizeof before)) {
          printf("different: flash %lu destination %u irq %d\\n",(unsigned long)a,b,irq);
          return 1;
        }
      }
  return 0;
}
'''
    cpp = '#include <initializer_list>\n' + cpp.replace('ORIGINAL', original).replace('CANDIDATE', body)
    # Near generated reads cast to 16 bits; far reads cast to 32 bits.
    assert (f'uint{bits}_t block_z') in cpp
    path = tmp_path / 'block.cpp'
    path.write_text(cpp)
    binary = tmp_path / 'block'
    subprocess.run(['g++', '-std=c++17', '-Wall', '-Wextra', '-Werror', str(path), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
