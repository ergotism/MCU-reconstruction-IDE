"""IR-модель, ASM/IR-скелеты и генерация C++ из IR.

Фикстура ``ir_timer_table.asm`` — дизассемблер приложения на сборке
``ir_timer_table.cpp``; тесты генератора не требуют установленного avr-gcc.
"""
import os
import re
import subprocess
import time
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest
from intelhex import IntelHex

from core.analysis.asm_reachability import analyze_asm_reachability
from core.analysis.code_tools import extract_cpp_outline
from core.analysis.ir_cpp_emitter import emit_cpp
from core.analysis.ir_exact_emitter import emit_exact_cpp, verify_exact
from core.analysis.ir_listing import render_asm_skeleton, render_ir_listing
from core.analysis.ir_program import build_ir_program
from core.backends.avr_backend import AVRBackend
from core.cpp_compiler import CppCompiler, stale_build_reason
from core.toolchain_finder import ToolchainPaths

FIXTURE = Path(__file__).parent / "fixtures" / "ir_timer_table.asm"
RESET, ISR, PICK, MAIN = 0x006C, 0x0094, 0x00B6, 0x00C4
# ir_mega_switch.cpp: switch через eijmp, конструктор через __tablejump2__, elpm
MEGA_FIXTURE = FIXTURE.with_name("ir_mega_switch.asm")
MEGA_SWITCH, MEGA_CTOR, MEGA_TABLEJUMP, EIJMP = 0x0156, 0x01BE, 0x01CC, 0x01DA


def _asm(*replacements: tuple[str, str]) -> str:
    text = FIXTURE.read_text(encoding="utf-8")
    for old, new in replacements:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    return text


def _program(raw_asm: str | None = None, **kwargs):
    return build_ir_program(raw_asm or _asm(), mcu_type="atmega328p", f_cpu=16_000_000, **kwargs)


def _mega_program():
    return build_ir_program(MEGA_FIXTURE.read_text(encoding="utf-8"), mcu_type="atmega2560", f_cpu=16_000_000)


def test_emitted_runtime_uses_guarded_sram_fast_path_by_default():
    for program in (_program(), _mega_program()):
        generated = emit_cpp(program)
        assert generated.ok, generated.problems
        code = generated.code
        assert code.count('if (a >= kRamStart && (uint16_t)(a - kRamStart) < kDataSize) '
                          'g_data[a - kRamStart] = v;') == 1
        assert 'else if ((uint16_t)(a - kRamStart) < kDataSize) g_data[a - kRamStart] = v;' not in code


def test_ir_program_resolves_switch_tables_and_constructors_on_mega():
    program = _mega_program()
    assert not program.problems and not program.report.unresolved_transfers
    cases = [0x018C, 0x0190, 0x0194, 0x0198, 0x019C, 0x01A0, 0x01B8]
    assert program.functions[MEGA_SWITCH].indirect == {EIJMP: cases}
    assert set(cases) <= set(program.functions[MEGA_SWITCH].addresses)
    assert program.functions[MEGA_TABLEJUMP].tail_calls == {EIJMP: [MEGA_CTOR]}
    assert program.functions[MEGA_CTOR].callers == {MEGA_TABLEJUMP}
    listing = render_ir_listing(program, {})
    for expected in ("switch: L_018C, L_0190", "call sub_01be", "flash[RAMPZ:Z+]"):
        assert expected in listing
    assert "switch: L_018C, L_0190" in render_asm_skeleton(program)


def test_cpp_for_mega_uses_eind_three_byte_pc_and_far_flash():
    result = emit_cpp(_mega_program())
    assert result.ok and not result.unsupported and not result.problems
    code = result.code
    assert "switch (((uint32_t)g_eind << 16) | pair(30)) {" in code
    assert "case 0x00C6: goto L_018C;" in code  # слово 0x00C6 = байт 0x018C
    assert "case 0x00DF: return fn_sub_01be();" in code
    assert "push24(" in code and "push16(" not in code
    assert "fw_lpm(far_z()" in code and "g_rampz = " in code


def test_ir_program_follows_vectors_and_calls_only():
    program = _program()
    assert not program.problems
    assert program.reset_address == RESET
    # пустые векторы ведут на __bad_interrupt и обработчиками не считаются
    assert [(v.name, v.handler) for v in program.vectors] == [("TIMER2_COMPA", ISR)]
    assert set(program.functions) == {RESET, ISR, PICK, MAIN}
    assert program.functions[PICK].callers == {MAIN}
    assert program.functions[ISR].is_isr
    assert 0x0068 not in program.records  # таблица PROGMEM — не код


def test_ir_function_names_are_identifiers_and_unique():
    program = _program(function_names={MAIN: "pick", PICK: "pick"})
    assert program.functions[MAIN].name == "pick"
    assert program.functions[PICK].name == "pick_00b6"
    assert _program(function_names={PICK: "не имя"}).functions[PICK].name == "sub_00b6"


def test_cpp_keeps_interrupt_table_and_loops():
    result = emit_cpp(_program())
    assert result.ok and not result.unsupported and not result.problems
    code = result.code
    assert "ISR(__vector_7)" in code
    assert "pgm_read_byte" in code and "0x01, 0x02, 0x04, 0x08" in code
    # прерывание сохраняет всё, что трогает: регистры не volatile, циклы синхронизируются
    assert "static uint8_t r[32];" in code
    assert "loop_sync();" in code


@pytest.mark.parametrize("replacements", [
    # регистр r24 не сохраняется
    (("push r24  ; 0x009E: 8f 93", "nop  ; 0x009E: 00 00"), ("pop r24  ; 0x00AA: 8f 91", "nop  ; 0x00AA: 00 00")),
    # флаги меняются, а SREG не восстанавливается
    (("out 0x3f, r0  ; 0x00AE: 0f be", "nop  ; 0x00AE: 00 00"),),
])
def test_cpp_keeps_registers_volatile_when_isr_leaves_state_visible(replacements):
    result = emit_cpp(_program(_asm(*replacements)))
    assert result.ok
    assert "static volatile uint8_t r[32];" in result.code


@pytest.mark.parametrize("old,new,reason", [
    ("ret  ; 0x00C2: 08 95", "ijmp  ; 0x00C2: 09 94", "косвенный"),
    ("sts 0x0070, r24  ; 0x00D4: 80 93 70 00", "sts 0x0060, r24  ; 0x00D4: 80 93 60 00", "WDTCSR"),
])
def test_untranslatable_instruction_fails_closed(old, new, reason):
    program = _program(_asm((old, new)))
    result = emit_cpp(program)
    assert not result.ok and result.code is None
    assert any(reason in why for why in result.unsupported.values())
    listing = render_ir_listing(program, result.unsupported, result.problems)
    assert "частично реконструировано" in listing
    assert re.search(rf"0x{min(result.unsupported):04X} .*!! ", listing)
    assert ("косвенные переходы, здесь не показан" in listing) == (reason == "косвенный")


def test_recursion_is_reported_as_a_problem():
    program = _program(_asm(("lpm r24, Z  ; 0x00C0: 84 91", "rcall sub_00b6  ; 0x00C0: fa df")))
    result = emit_cpp(program)
    assert not result.ok
    assert any("Рекурсивные" in problem for problem in result.problems)


def test_skeletons_cover_every_function_with_status():
    program = _program()
    skeleton = render_asm_skeleton(program, {PICK: "timer_guess"})
    for entry in program.functions:
        assert f"@ 0x{entry:04X}" in skeleton
    assert skeleton.count("статус: инвентаризировано") >= len(program.functions)
    assert "гипотеза [AUTO]: timer_guess" in skeleton
    assert "циклы (заголовок ← замыкающий блок): L_0082 ← 0x0080" in skeleton
    assert "косвенные переходы, здесь не показан" not in skeleton
    listing = render_ir_listing(program, {})
    for expected in ("r30:u8 = r24", "r24:u8 = flash[Z]", "if C goto L_00EA", "call sub_00b6"):
        assert expected in listing


def test_reachability_reads_vector_table_without_function_label():
    report = analyze_asm_reachability(_asm(), [0], mcu_type="atmega328p", f_cpu=16_000_000)
    addresses = {int(record["address"], 16) for record in report.instruction_records}
    assert {0x0000, RESET, MAIN} <= addresses


def test_generated_cpp_compiles_for_the_target(tmp_path):
    compiler = CppCompiler()
    if not (compiler.gpp_path and compiler.objcopy_path):
        pytest.skip("avr-g++ / avr-objcopy не установлены")
    built = compiler.compile_cpp(emit_cpp(_program()).code, tmp_path / "ir.hex")
    assert built["success"], built.get("error")
    assert 0 < built["flash_used"] <= built["flash_size"] == 32 * 1024


def test_generated_mega_cpp_compiles_for_the_target(tmp_path):
    compiler = CppCompiler()
    if not (compiler.gpp_path and compiler.objcopy_path):
        pytest.skip("avr-g++ / avr-objcopy не установлены")
    built = compiler.compile_cpp(emit_cpp(_mega_program()).code, tmp_path / "ir.hex", mcu_type="atmega2560")
    assert built["success"], built.get("error")


def test_image_larger_than_flash_is_a_failed_build(tmp_path):
    gpp, objcopy = tmp_path / "avr-g++", tmp_path / "avr-objcopy"
    gpp.write_text("")
    objcopy.write_text("")
    compiler = CppCompiler(toolchain=ToolchainPaths(avr_gpp=gpp, avr_objcopy=objcopy))

    def fake_run(cmd, **_kwargs):
        if cmd[0] == str(objcopy):
            image = IntelHex()
            image[32 * 1024] = 0
            image.write_hex_file(cmd[-1])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with patch("core.cpp_compiler.subprocess.run", side_effect=fake_run):
        built = compiler.compile_cpp("int main(){}", tmp_path / "big.hex")
    assert not built["success"] and built["stage"] == "size"
    assert "не помещается" in built["error"]
    assert stale_build_reason(tmp_path / "big.hex", "int main(){}")


def test_outline_skips_attributes_and_macro_bodies():
    code = (
        "#define FN(name) \\\n  static int name(int a) { \\\n    return a; \\\n  }\n"
        "static __attribute__((noinline)) void trap(int at) {\n}\n"
    )
    assert [item["name"] for item in extract_cpp_outline(code)] == ["trap"]


def test_gui_builds_skeletons_and_fills_cpp_tab(tmp_path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication, QMessageBox

    from core.i18n import tr
    from gui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    win = MainWindow(workspace_dir=tmp_path)
    try:
        win.current_mcu = "atmega328p"
        win._set_raw_asm(_asm())
        win.action_build_skeletons()
        assert "sub_00b6" in win.asm_skeleton_editor.toPlainText()
        assert "flash[Z]" in win.ir_skeleton_editor.toPlainText()
        assert win.lbl_asm_skeleton.text() == tr("lbl_skeleton_current")

        win.cpp_editor.setPlainText("// мой код")
        with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.No):
            win.action_generate_cpp_from_ir()
        assert win.cpp_editor.toPlainText() == "// мой код"
        with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
            win.action_generate_cpp_from_ir()
        assert "ISR(__vector_7)" in win.cpp_editor.toPlainText()
        assert win.right_tabs.currentIndex() == 2
        assert win.btn_cpp_io.text() == tr('btn_cpp_io')
        with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
            win.action_generate_cpp_io()
        assert '_SFR_IO8(io_DDRB)' in win.cpp_editor.toPlainText()
        assert 'timing NOT_VERIFIED' in win.cpp_editor.toPlainText()
        assert win.right_tabs.currentIndex() == 2
        assert win.act_m_cpp_io.text() == tr('menu_cpp_io')

        win.asm_editor.appendPlainText("    nop  ; 0x00FE: 00 00")
        win._update_skeleton_status()
        assert win.lbl_ir_skeleton.text() == tr("lbl_skeleton_stale")
        win._clear_skeletons()
        assert not win.asm_skeleton_editor.toPlainText()
    finally:
        win.close()
        app.processEvents()


# --- вызовы по указателю и точный вариант ----------------------------------

_POINTERS_CPP = """
#include <avr/io.h>
#include <avr/pgmspace.h>
#include <util/delay.h>
static void on() { PORTB |= _BV(5); }
static void off() { PORTB &= ~_BV(5); }
static void (*const actions[])() PROGMEM = {on, off, on};
static const char text[] PROGMEM = "hello";
static volatile uint8_t levels[3] = {1, 2, 3};
int main() {
  DDRB = _BV(5);
  UBRR0 = 103;
  UCSR0B = _BV(TXEN0);
  volatile uint8_t pick = 0;
  for (uint8_t i = 0;; ++i) {
    reinterpret_cast<void (*)()>(pgm_read_word(&actions[(pick + i) % 3]))();
    UDR0 = pgm_read_byte(&text[i % 5]) ^ levels[i % 3];
    _delay_ms(1);
  }
}
"""

# ATmega4809: строки и таблица указателей в .rodata после кода, читаются через LD по 0x4000+
_MAPPED_FLASH_CPP = """
#include <avr/io.h>
#include <util/delay.h>
static const char one[] = "one\\r\\n", two[] = "two\\r\\n";
static const char *const names[] = {one, two};
int main() {
  USART3.BAUD = 1667;
  USART3.CTRLB = USART_TXEN_bm;
  volatile uint8_t pick = 0;
  for (uint8_t i = 0;; ++i) {
    for (const char *p = names[(pick + i) & 1]; *p; ++p) {
      while (!(USART3.STATUS & USART_DREIF_bm)) {}
      USART3.TXDATAL = *p;
    }
    _delay_ms(1);
  }
}
"""


def _toolchain():
    compiler, backend = CppCompiler(), AVRBackend()
    if not (compiler.gpp_path and compiler.objcopy_path and backend.check_tools()[0]):
        pytest.skip("AVR-тулчейн не установлен")
    return compiler, backend


def _listing_of(source: str, mcu: str, tmp_path: Path) -> tuple[CppCompiler, str]:
    compiler, backend = _toolchain()
    built = compiler.compile_cpp(source, tmp_path / "fw.hex", mcu_type=mcu)
    assert built["success"], built.get("error")
    return compiler, backend.disassemble(tmp_path / "fw.hex", mcu_type=mcu)["asm_text"]


def _insert_before_first(code: str, mnemonic: str, extra: str) -> str:
    """Добавляет инструкцию в блок точного варианта перед первой ``mnemonic``."""
    changed, count = re.subn(rf'^(  "  {mnemonic}\b)', f'  "  {extra}\\\\n"\n\\1', code, count=1, flags=re.M)
    assert count == 1, mnemonic
    return changed


def test_function_that_ends_with_an_indirect_jump_may_return():
    asm = (
        '.section .text,"ax",@progbits\n'
        "sub_0000:\n"
        "    rcall sub_0006  ; 0x0000: 02 d0\n"
        "    ret             ; 0x0002: 08 95\n"
        "sub_0006:\n"
        "    ijmp            ; 0x0006: 09 94\n"
    )
    report = analyze_asm_reachability(asm, [0x0000])
    assert 0x0002 in report.reachable_addresses


def test_exact_cpp_keeps_vectors_tables_and_labels_without_toolchain():
    program = _program()
    result = emit_exact_cpp(program, _asm())
    assert result.ok and result.end == max(program.flash) + 1
    assert ".set __vector_7, fw_ISR_TIMER2_COMPA" in result.code
    assert ".pushsection .progmem.gcc_fw" in result.code
    mega = emit_exact_cpp(_mega_program(), MEGA_FIXTURE.read_text(encoding="utf-8"))
    assert mega.ok
    assert ".word pm(fw_L_018C)" in mega.code                        # таблица switch, без .org
    assert re.search(r"subi r30, pm_lo8\(-\(fw_\w+\)\)", mega.code)  # начало таблицы


def test_icall_through_a_progmem_table_is_translated_and_exact_variant_verified(tmp_path):
    compiler, asm = _listing_of(_POINTERS_CPP, "atmega328p", tmp_path)
    program = build_ir_program(asm, mcu_type="atmega328p", f_cpu=16_000_000)
    assert program.has_indirect and len(set(program.indirect_targets.values())) == 2

    translated = emit_cpp(program)
    assert translated.ok, translated.problems
    assert translated.code.count("case 0x") >= 2 and "fw_icall(" in translated.code
    built = compiler.compile_cpp(translated.code, tmp_path / "ir.hex")
    assert built["success"], built.get("error")

    result = verify_exact(program, asm, emit_exact_cpp(program, asm), compiler)
    assert result.verified, result.verify_note
    assert result.anchors >= 2  # функции из таблицы закреплены по адресам
    assert "lo8(fw_data_load)" in result.code  # копирование .data — метками
    grown = compiler.compile_cpp(_insert_before_first(result.code, "sbi", "nop"), tmp_path / "x.hex")
    assert not grown["success"] and ".org backwards" in grown["error"]


def test_address_inside_an_interrupt_handler_is_not_a_call_target(tmp_path):
    _compiler, backend = _toolchain()
    vectors = "\n".join(["    jmp reset"] + ["    jmp isr" if n == 1 else "    jmp bad" for n in range(1, 26)])
    source = f"""
.section .text
.global __vectors
__vectors:
{vectors}
table:
    .word pm(isr_tail_part)
reset:
    eor r1, r1
    ldi r30, lo8(pm(work))
    ldi r31, hi8(pm(work))
    icall
loop:
    rjmp loop
work:
    ret
isr:
    push r24
    rjmp isr_end
isr_tail_part:
    nop
isr_end:
    pop r24
    reti
bad:
    jmp 0
"""
    (tmp_path / "isr.s").write_text(source, encoding="utf-8")
    built = backend.assemble(tmp_path / "isr.s", tmp_path / "isr.hex")
    assert built["success"], built["error"]
    asm = backend.disassemble(tmp_path / "isr.hex")["asm_text"]
    program = build_ir_program(asm, mcu_type="atmega328p", f_cpu=16_000_000)
    names = {program.functions[a].entry for a in program.indirect_targets.values()}
    assert len(names) == 1  # только work: адрес в хвосте ISR не функция
    assert emit_cpp(program).ok, emit_cpp(program).problems


def test_exact_cpp_handles_call_prologues(tmp_path):
    compiler, backend = _toolchain()
    source = tmp_path / "p.cpp"
    source.write_text(
        "#include <avr/io.h>\n"
        "__attribute__((noinline)) static uint32_t mix(uint32_t a, uint32_t b, uint32_t c) {\n"
        "  volatile uint32_t x = a * b; volatile uint32_t y = b * c; return x + y * a + c;\n}\n"
        "int main() { uint32_t i = 1; for (;;) { PORTB = mix(i, i + 3, PINB) >> 8; i++; } }\n",
        encoding="utf-8",
    )
    subprocess.run([str(compiler.gpp_path), "-mmcu=atmega328p", "-Os", "-mcall-prologues",
                    "-o", str(tmp_path / "p.elf"), str(source)], check=True, capture_output=True)
    subprocess.run([str(compiler.objcopy_path), "-O", "ihex", str(tmp_path / "p.elf"),
                    str(tmp_path / "p.hex")], check=True, capture_output=True)
    asm = backend.disassemble(tmp_path / "p.hex")["asm_text"]
    program = build_ir_program(asm, mcu_type="atmega328p", f_cpu=16_000_000)
    result = verify_exact(program, asm, emit_exact_cpp(program, asm), compiler)
    assert result.verified, result.verify_note
    assert "ldi r30, pm_lo8(fw_" in result.code and "ldi r31, pm_hi8(fw_" in result.code
    translated = emit_cpp(program)
    assert translated.ok, (translated.problems, translated.unsupported)


def test_exact_cpp_for_4809_pins_data_read_through_the_mapped_flash(tmp_path):
    compiler, asm = _listing_of(_MAPPED_FLASH_CPP, "atmega4809", tmp_path)
    program = build_ir_program(asm, mcu_type="atmega4809", f_cpu=16_000_000)
    assert emit_cpp(program).problems == ["MCU atmega4809 не поддерживается генератором (нужен классический AVR)."]

    result = verify_exact(program, asm, emit_exact_cpp(program, asm), compiler)
    assert result.verified, result.verify_note
    assert re.search(r'\.org 0x[0-9A-F]+, 0\\n" +// закреплено по адресу 0x[0-9A-F]+\n  "  \.byte 0x6F, 0x6E, 0x65',
                     result.code)  # строка "one" не может сдвинуться
    grown = _insert_before_first(result.code, "ld", "nop")
    built = compiler.compile_cpp(grown, tmp_path / "x.hex", mcu_type="atmega4809")
    assert not built["success"] and ".org backwards" in built["error"]


def test_gui_exact_cpp_is_checked_in_the_background(tmp_path):
    _toolchain()
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication, QMessageBox

    from gui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    win = MainWindow(workspace_dir=tmp_path)
    messages = []

    def wait():
        deadline = time.monotonic() + 120
        while win.worker is not None or win._pending_pin_list is not None:
            app.processEvents()
            time.sleep(0.01)
            assert time.monotonic() < deadline

    def answer(button):
        return lambda *args, **_kwargs: messages.append(args[2]) or button

    try:
        win.current_mcu = "atmega328p"
        win._set_raw_asm(_asm())
        win.cpp_editor.clear()
        win.action_generate_cpp_exact()
        wait()
        assert "точный вариант" in win.cpp_editor.toPlainText()
        assert "ВНИМАНИЕ" not in win.cpp_editor.toPlainText()

        # ASM изменился, пока шла проверка: результат не вставляется
        win.cpp_editor.setPlainText("// мой код")
        with patch.object(QMessageBox, "warning", side_effect=answer(QMessageBox.StandardButton.Ok)):
            win.action_generate_cpp_exact()
            win.asm_editor.appendPlainText("    nop  ; 0x00FE: 00 00")
            wait()
        assert win.cpp_editor.toPlainText() == "// мой код" and "изменились" in messages[-1]

        # проверка не прошла: без согласия код не вставляется
        win._set_raw_asm(_asm())
        failed = lambda program, raw, result, compiler: replace(result, verified=False, verify_note="байты")
        with patch("gui.pipeline_worker.verify_exact", side_effect=failed), \
                patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes), \
                patch.object(QMessageBox, "warning", side_effect=answer(QMessageBox.StandardButton.No)):
            win.action_generate_cpp_exact()
            wait()
        assert win.cpp_editor.toPlainText() == "// мой код" and "Проверка не пройдена" in messages[-1]
        with patch("gui.pipeline_worker.verify_exact", side_effect=failed), \
                patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes), \
                patch.object(QMessageBox, "warning", side_effect=answer(QMessageBox.StandardButton.Yes)):
            win.action_generate_cpp_exact()
            wait()
        assert "// ВНИМАНИЕ: сборкой не проверено" in win.cpp_editor.toPlainText()
    finally:
        win.close()
        app.processEvents()
