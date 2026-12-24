"""Execute the original and structured emitted C++ loop on a stateful host."""
import shutil
import subprocess

import pytest

from tests.test_ir_structured_loops import BASE, DIRECT, PREHEADER, emitted
from core.analysis.ir_structured_loops import structure_copy_loops


@pytest.mark.parametrize('precheck', [False, True])
def test_host_loop_state_and_order_with_interleaved_register_change(tmp_path, precheck):
    if not shutil.which('g++'):
        pytest.skip('g++ unavailable')
    program, original = emitted(BASE if precheck else BASE.replace(PREHEADER, DIRECT))
    new = structure_copy_loops(program, original.code)
    assert new.count == 1

    def loop(source):
        return ('L_0080:' + source.split('L_0080:', 1)[1].split('  push16(', 1)[0])

    cpp = r'''
#include <cstdint>
#include <cstdio>
#include <cstring>
static uint8_t r[32], sr;
static uint16_t x;
static uint16_t writes[32]; static int count, syncs;
static bool interrupt_after_second_write;
static uint16_t pair(int) { return x; }
static void set_pair(int, uint16_t value) { x=value; r[26]=value; r[27]=value>>8; }
static void mem_write(uint16_t address, uint8_t value, uint16_t) {
  writes[count++] = ((address & 0xff) << 8) | value;
  if (interrupt_after_second_write && count == 2) r[1] ^= 0xff;
}
static void do_cp(uint8_t value, uint8_t target, uint8_t) {
  sr = (sr & ~2) | (value == target ? 2 : 0);
}
static void do_cpc(uint8_t value, uint8_t target, uint8_t) {
  sr = (sr & ~2) | ((value == target && (sr & 2)) ? 2 : 0);
}
static void loop_sync() { ++syncs; }
struct State { uint8_t regs[32], flags; uint16_t pointer, writes[32]; int count, syncs; };
static State snapshot() {
  State result{}; memcpy(result.regs, r, sizeof r); result.flags=sr;
  result.pointer=x; memcpy(result.writes,writes,sizeof writes);
  result.count=count; result.syncs=syncs; return result;
}
static void reset(uint16_t initial, bool irq) {
  memset(r, 0x37, sizeof r); memset(writes,0,sizeof writes);
  count=syncs=0; sr=0x40; set_pair(26, initial);
  r[1]=0xa5; r[18]=1; interrupt_after_second_write=irq;
}
static State before(uint16_t initial, bool irq) {
  reset(initial, irq);
  goto L_0080; // exercise the preheader's external entry
  ORIGINAL
  return snapshot();
}
static State after(uint16_t initial, bool irq) {
  reset(initial, irq);
  goto L_0080; // exercise the preheader's external entry
  CANDIDATE
  return snapshot();
}
int main() {
  for(uint16_t start: {0x100,0xff,0xfe,0xfd}) for(bool irq: {false,true}) {
    auto a=before(start,irq), b=after(start,irq);
    if(memcmp(&a,&b,sizeof a)) {
      printf("mismatch initial=%u irq=%d\n",start,irq); return 1;
    }
  }
  return 0;
}
'''
    cpp = '#include <initializer_list>\n' + cpp.replace('ORIGINAL', loop(original.code)).replace('CANDIDATE', loop(new.code))
    if precheck:
        cpp = cpp.replace('goto L_0080; // exercise the preheader\'s external entry',
                          'if (initial == 0x100) { goto L_0080; }\n  goto L_0082; // exercise both entries')
    path, binary = tmp_path / 'loop.cpp', tmp_path / 'loop'
    path.write_text(cpp)
    subprocess.run(['g++', '-std=c++17', '-Wall', '-Wextra', '-Werror', str(path), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
