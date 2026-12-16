"""Тесты Stage 6B: глубокий оффлайн статический анализ (Data-Flow, ABI, switch, struct, PROGMEM, WDT)."""

from __future__ import annotations

import struct
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.analysis import (
    AnalysisDB,
    BinaryInspector,
    FunctionRecord,
    StaticAnalysisPipeline,
    analyze_function_dataflow,
    generate_c_skeleton,
    get_hardware_defs,
)
from core.analysis.dataflow import TOP, UNDEF, get_pair_const
from core.analysis.static_analyzer import ParsedInsn


def _reg_fn(db: AnalysisDB, addr: int, name: str) -> None:
    ah = f"0x{addr:04X}"
    db.functions[ah] = FunctionRecord(
        address=addr,
        address_hex=ah,
        original_name=name,
        is_entry=name in ("reset_handler", "main") or name.startswith(("ISR_", "__vector_")),
    )


def _mk_ins(addr: int, mnem: str, ops: str = "", fn: str = "f") -> ParsedInsn:
    tup = tuple(p.strip() for p in ops.split(",") if p.strip()) if ops else ()
    return ParsedInsn(
        line_no=1,
        addr=addr,
        addr_hex=f"0x{addr:04X}",
        mnemonic=mnem,
        ops_raw=ops,
        operands=tup,
        comment="",
        func_name=fn,
        func_addr_hex="0x0000",
        section=".text",
        is_raw=False,
    )


def test_format_bitmask_timers_adc_uart_wdt_gpio():
    hw = get_hardware_defs("atmega328p", board_id="arduino_uno")

    t0 = hw.lookup_io(0x25)  # TCCR0B
    assert t0 is not None
    txt_t0 = hw.format_bitmask(t0, 0x05)
    assert "CS02" in txt_t0 and "CS00" in txt_t0 and "/1024" in txt_t0

    t2 = hw.lookup_mem(0xB1)  # TCCR2B
    assert t2 is not None
    assert "/128" in hw.format_bitmask(t2, 0x05)

    adc = hw.lookup_mem(0x7A)  # ADCSRA
    assert adc is not None
    txt_adc = hw.format_bitmask(adc, 0x87, f_cpu=16_000_000)
    assert "ADEN" in txt_adc and "125 kHz" in txt_adc and "/128" in txt_adc

    uc = hw.lookup_mem(0xC2)  # UCSR0C
    assert uc is not None
    assert "8N1" in hw.format_bitmask(uc, 0x06)
    assert "8E2" in hw.format_bitmask(uc, 0x2E)

    wdt = hw.lookup_mem(0x60)  # WDTCSR
    assert wdt is not None
    assert "WDE" in hw.format_bitmask(wdt, 0x0E) and "~1 s" in hw.format_bitmask(wdt, 0x0E)
    assert "~8 s" in hw.format_bitmask(wdt, 0x29)

    pb = hw.lookup_io(0x05)  # PORTB
    assert pb is not None
    txt_pb = hw.format_bitmask(pb, 0x20)
    assert "PORTB5" in txt_pb and "D13" in txt_pb

    assert "stopped" in hw.format_bitmask(t0, 0x00)


def test_analysis_db_clear_layer_data_types_and_helpers():
    db = AnalysisDB(mcu_type="atmega328p")
    _reg_fn(db, 0x0040, "sub_0040")
    db.define_type("auto_t", "struct auto_t { uint8_t a; };", layer="auto", rationale="auto")
    db.define_type("shared_t", "struct shared_t { uint8_t x; };", layer="auto", rationale="auto")
    db.define_type("shared_t", "struct shared_t { uint16_t x; };", layer="user", rationale="user")

    db.set_function_summary(0x0040, "s", prototype="void sub_0040(uint8_t a)", layer="auto")
    p_auto = db.resolve_function_prototype(0x0040)
    assert p_auto is not None and p_auto["layer"] == "auto" and "uint8_t a" in p_auto["prototype"]

    db.set_function_summary(0x0040, "s", prototype="void sub_0040(uint16_t ms)", layer="user")
    p_user = db.resolve_function_prototype(0x0040)
    assert p_user is not None and p_user["layer"] == "user" and "uint16_t ms" in p_user["prototype"]

    types = {t["name"]: t for t in db.list_resolved_types()}
    assert set(types.keys()) == {"auto_t", "shared_t"}
    assert types["shared_t"]["layer"] == "user" and "uint16_t" in types["shared_t"]["definition"]

    with db.transaction("clear auto", layer="auto"):
        removed = db.clear_layer("auto")
    assert removed >= 2
    assert "auto_t" not in db.data_types
    assert "shared_t" in db.data_types and "auto" not in db.data_types["shared_t"].layers
    assert db.resolve_function_prototype(0x0040)["layer"] == "user"

    assert db.can_undo
    db.undo()
    assert "auto_t" in db.data_types


def test_dataflow_constant_propagation_and_join():
    insns = [
        _mk_ins(0x00, "ldi", "r16, 0x04"),
        _mk_ins(0x02, "ldi", "r24, 0x10"),
        _mk_ins(0x04, "ori", "r24, 0x05"),
        _mk_ins(0x06, "mov", "r25, r1"),
        _mk_ins(0x08, "adiw", "r24, 0x03"),
        _mk_ins(0x0A, "tst", "r22"),
        _mk_ins(0x0C, "breq", ".+4"),
        _mk_ins(0x0E, "ldi", "r18, 0xAA"),
        _mk_ins(0x10, "rjmp", ".+2"),
        _mk_ins(0x12, "ldi", "r18, 0xBB"),
        _mk_ins(0x14, "nop"),
        _mk_ins(0x16, "rcall", "0x0100"),
        _mk_ins(0x18, "ret"),
    ]
    df = analyze_function_dataflow("0x0000", insns, {})
    assert not df.simplified
    assert df.regs_before[4][24] == 0x15
    assert df.regs_before[4][25] == 0x00
    assert get_pair_const(df.regs_before[5], 24) == 0x0018
    # После merge двух разных веток r18 -> TOP, r16 сохраняет 0x04
    assert df.regs_before[10][18] == TOP
    assert df.regs_before[10][16] == 0x04
    assert df.regs_before[10][16] != UNDEF
    # После rcall caller-saved r24 -> TOP, r1 == 0, callee-saved r16 == 0x04
    assert df.regs_before[12][24] == TOP
    assert df.regs_before[12][1] == 0
    assert df.regs_before[12][16] == 0x04


def test_dataflow_pair_base_subi_sbci_and_add_adc():
    # subi/sbci lo8(-0x0160) / hi8(-0x0160): 0x10000 - 0x0160 = 0xFEA0
    insns1 = [
        _mk_ins(0x00, "movw", "r30, r24"),
        _mk_ins(0x02, "subi", "r30, 0xA0"),
        _mk_ins(0x04, "sbci", "r31, 0xFE"),
        _mk_ins(0x06, "lpm", "r24, Z"),
        _mk_ins(0x08, "ret"),
    ]
    df1 = analyze_function_dataflow("0x0000", insns1, {})
    assert df1.pair_base_before[3].get(30) == 0x0160

    insns2 = [
        _mk_ins(0x00, "ldi", "r30, 0x00"),
        _mk_ins(0x02, "ldi", "r31, 0x02"),
        _mk_ins(0x04, "add", "r30, r24"),
        _mk_ins(0x06, "adc", "r31, r1"),
        _mk_ins(0x08, "lpm", "r24, Z"),
        _mk_ins(0x0A, "ret"),
    ]
    df2 = analyze_function_dataflow("0x0000", insns2, {})
    assert df2.pair_base_before[4].get(30) == 0x0200


def test_dataflow_liveness_and_abi_signatures():
    asm = (
        "sub_0040:\n"
        "    ldi r24, 0x00      ; 0x0040\n"
        "    sts 0x00c5, r24    ; 0x0042\n"
        "    ldi r24, 0x67      ; 0x0046\n"
        "    sts 0x00c4, r24    ; 0x0048\n"
        "    ldi r24, 0x18      ; 0x004C\n"
        "    sts 0x00c1, r24    ; 0x004E\n"
        "    ret                ; 0x0052\n"
        "\n"
        "sub_0060:\n"
        "    lds r25, 0x00c0    ; 0x0060\n"
        "    sbrs r25, 5        ; 0x0064\n"
        "    rjmp .-8           ; 0x0066\n"
        "    sts 0x00c6, r24    ; 0x0068\n"
        "    ret                ; 0x006C\n"
        "\n"
        "sub_0080:\n"
        "    push r16           ; 0x0080\n"
        "    lds r24, 0x0078    ; 0x0082\n"
        "    lds r25, 0x0079    ; 0x0086\n"
        "    pop r16            ; 0x008A\n"
        "    ret                ; 0x008C\n"
        "\n"
        "add16:\n"
        "    add r24, r22       ; 0x00A0\n"
        "    adc r25, r23       ; 0x00A2\n"
        "    ret                ; 0x00A4\n"
        "\n"
        "wrap_putc:\n"
        "    rcall sub_0060     ; 0x00B0\n"
        "    ret                ; 0x00B2\n"
        "\n"
        "main:\n"
        "    rcall sub_0040     ; 0x00C0\n"
        "    ldi r24, 0x41      ; 0x00C2\n"
        "    rcall sub_0060     ; 0x00C4\n"
        "    rcall sub_0080     ; 0x00C6\n"
        "    sts 0x0100, r24    ; 0x00C8\n"
        "    sts 0x0101, r25    ; 0x00CC\n"
        "    rjmp .-2           ; 0x00D0\n"
    )
    db = AnalysisDB(mcu_type="atmega328p")
    _reg_fn(db, 0x00A0, "add16")
    _reg_fn(db, 0x00B0, "wrap_putc")
    rep = StaticAnalysisPipeline().run(asm, db, mcu_type="atmega328p", f_cpu=16_000_000)
    assert not rep.cancelled
    assert "dataflow_abi" in rep.passes_run
    assert "structs_tables_switch" in rep.passes_run
    assert rep.prototypes_inferred >= 5

    p_init = db.resolve_function_prototype(0x0040)["prototype"]
    assert p_init.startswith("void ") and p_init.endswith("(void)")

    p_putc = db.resolve_function_prototype(0x0060)["prototype"]
    assert p_putc.startswith("void ") and "(uint8_t " in p_putc

    p_adc = db.resolve_function_prototype(0x0080)["prototype"]
    assert p_adc.startswith("uint16_t ") and p_adc.endswith("(void)")

    p_add = db.resolve_function_prototype(0x00A0)["prototype"]
    assert p_add == "uint16_t add16(uint16_t arg0, uint16_t arg1)"

    p_wrap = db.resolve_function_prototype(0x00B0)["prototype"]
    assert p_wrap == "void wrap_putc(uint8_t arg0)"

    # На месте вызова sub_0060 с 'A' (0x41) должен быть verbose-комментарий с аргументом
    rendered = db.render_annotated_asm(asm, verbosity="verbose")
    assert "0x41 ('A')" in rendered
    assert "TXEN0" in rendered and "RXEN0" in rendered


def test_sfr_masks_uart_df_and_nested_delay():
    asm = (
        "sub_0020:\n"
        "    ldi r24, 0x05      ; 0x0020\n"
        "    out 0x25, r24      ; 0x0022\n"
        "    ldi r24, 0x87      ; 0x0024\n"
        "    sts 0x007a, r24    ; 0x0026\n"
        "    ldi r20, 0x67      ; 0x002A\n"
        "    mov r24, r20       ; 0x002C\n"
        "    sts 0x00c4, r24    ; 0x002E\n"
        "    ldi r18, 0x11      ; 0x0032\n"
        "    ldi r24, 0x55      ; 0x0034\n"
        "    ldi r25, 0x3C      ; 0x0036\n"
        "    subi r24, 0x01     ; 0x0038\n"
        "    sbci r25, 0x00     ; 0x003A\n"
        "    sbci r18, 0x00     ; 0x003C\n"
        "    brne .-8           ; 0x003E\n"
        "    ret                ; 0x0040\n"
    )
    db = AnalysisDB(mcu_type="atmega328p")
    rep = StaticAnalysisPipeline().run(asm, db, mcu_type="atmega328p", f_cpu=16_000_000)
    assert rep.sfr_masks_decoded >= 2
    txt = db.render_annotated_asm(asm, verbosity="compact")
    assert "prescaler /1024" in txt
    assert "125 kHz" in txt
    assert "9600 бод" in txt
    assert "_delay_ms:" in txt and "мс" in txt


def test_polling_and_wdt_busy_wait():
    base_asm = (
        "__bad_interrupt:\n"
        "    rjmp .-2           ; 0x0020\n"
        "\n"
        "sub_0040:\n"
        "    lds r24, 0x00c0    ; 0x0040\n"
        "    sbrs r24, 5        ; 0x0044\n"
        "    rjmp .-8           ; 0x0046\n"
        "    sbis 0x2d, 7       ; 0x0048\n"
        "    rjmp .-4           ; 0x004A\n"
        "    ret                ; 0x004C\n"
        "\n"
        "halt_fn:\n"
        "    rjmp .-2           ; 0x0050\n"
    )
    # 1) Без WDT: нет находок wdt_busy_wait, но polling аннотирован
    db_no = AnalysisDB(mcu_type="atmega328p")
    _reg_fn(db_no, 0x0020, "__bad_interrupt")
    _reg_fn(db_no, 0x0050, "halt_fn")
    rep_no = StaticAnalysisPipeline().run(base_asm, db_no, mcu_type="atmega328p")
    assert rep_no.busy_waits_found == 3
    wdt_f_no = [f for f in db_no.list_findings() if f["category"] == "wdt_busy_wait"]
    assert wdt_f_no == []
    rendered = db_no.render_annotated_asm(base_asm, verbosity="compact")
    assert "ждать UCSR0A.UDRE0 == 1" in rendered
    assert "ждать SPSR.SPIF == 1" in rendered

    # 2) С WDT (`wdr` в другой функции): появляются MEDIUM и LOW, но не на __bad_interrupt
    wdt_asm = base_asm + "\nkick_wdt:\n    wdr ; 0x0060\n    ret ; 0x0062\n"
    db_yes = AnalysisDB(mcu_type="atmega328p")
    _reg_fn(db_yes, 0x0020, "__bad_interrupt")
    _reg_fn(db_yes, 0x0050, "halt_fn")
    _reg_fn(db_yes, 0x0060, "kick_wdt")
    StaticAnalysisPipeline().run(wdt_asm, db_yes, mcu_type="atmega328p")
    wdt_f = [f for f in db_yes.list_findings() if f["category"] == "wdt_busy_wait"]
    addrs = {f["address"]: f["severity"] for f in wdt_f}
    assert "0x0020" not in addrs  # __bad_interrupt не трогаем
    assert addrs.get("0x0040") == "MEDIUM"
    assert addrs.get("0x0048") == "MEDIUM"
    assert addrs.get("0x0050") == "LOW"


def test_switch_table_ijmp_and_cascade_cpi(tmp_path: Path):
    # Таблица переходов по 0x0100: 3 word-адреса -> байтовые 0x0030, 0x0034, 0x0038
    blob = bytearray(b"\xFF" * 0x0120)
    struct.pack_into("<HHH", blob, 0x0100, 0x0018, 0x001A, 0x001C)
    bin_path = tmp_path / "fw.bin"
    bin_path.write_bytes(blob)
    insp = BinaryInspector.from_file(bin_path)

    # -0x0100 mod 65536 = 0xFF00 -> subi 0x00, sbci 0xFF
    asm = (
        "sw_tbl:\n"
        "    cpi r24, 3         ; 0x0010\n"
        "    brcc .+38          ; 0x0012\n"
        "    movw r30, r24      ; 0x0014\n"
        "    lsl r30            ; 0x0016\n"
        "    rol r31            ; 0x0018\n"
        "    subi r30, 0x00     ; 0x001A\n"
        "    sbci r31, 0xFF     ; 0x001C\n"
        "    lpm r0, Z+         ; 0x001E\n"
        "    lpm r31, Z         ; 0x0020\n"
        "    mov r30, r0        ; 0x0022\n"
        "    ijmp               ; 0x0024\n"
        "    nop                ; 0x0030\n"
        "    ret                ; 0x0032\n"
        "    nop                ; 0x0034\n"
        "    ret                ; 0x0036\n"
        "    nop                ; 0x0038\n"
        "    ret                ; 0x003A\n"
        "\n"
        "sw_casc:\n"
        "    cpi r24, 1         ; 0x0060\n"
        "    breq .+16          ; 0x0062\n"
        "    cpi r24, 2         ; 0x0064\n"
        "    breq .+14          ; 0x0066\n"
        "    cpi r24, 5         ; 0x0068\n"
        "    breq .+12          ; 0x006A\n"
        "    ret                ; 0x006C\n"
        "    nop                ; 0x0074\n"
        "    nop                ; 0x0076\n"
        "    ret                ; 0x0078\n"
    )
    db = AnalysisDB(mcu_type="atmega328p")
    _reg_fn(db, 0x0010, "sw_tbl")
    _reg_fn(db, 0x0060, "sw_casc")
    rep = StaticAnalysisPipeline().run(asm, db, mcu_type="atmega328p", inspector=insp)
    assert rep.switches_found >= 2
    xr_case0 = db.get_xrefs("0x0030")
    assert any(x["kind"] == "switch" for x in xr_case0)
    txt = db.render_annotated_asm(asm, verbosity="compact")
    assert "таблица переходов 0x0100" in txt
    assert "case 0:" in txt and "case 2:" in txt
    assert "каскад из 3 веток (1, 2, 5)" in txt


def test_stack_frame_and_sram_struct_detection():
    asm = (
        "fn_fp:\n"
        "    push r28           ; 0x0010\n"
        "    push r29           ; 0x0012\n"
        "    in r28, 0x3d       ; 0x0014\n"
        "    in r29, 0x3e       ; 0x0016\n"
        "    sbiw r28, 8        ; 0x0018\n"
        "    std Y+1, r24       ; 0x001A\n"
        "    ldd r24, Y+1       ; 0x001C\n"
        "    adiw r28, 8        ; 0x001E\n"
        "    pop r29            ; 0x0020\n"
        "    pop r28            ; 0x0022\n"
        "    ret                ; 0x0024\n"
        "\n"
        "fn_struct:\n"
        "    ldi r30, 0x20      ; 0x0040\n"
        "    ldi r31, 0x01      ; 0x0042\n"
        "    std Z+0, r24       ; 0x0044\n"
        "    std Z+1, r25       ; 0x0046\n"
        "    std Z+4, r22       ; 0x0048\n"
        "    ret                ; 0x004A\n"
        "\n"
        "fn_dyn:\n"
        "    ldd r18, Z+0       ; 0x0060\n"
        "    ldd r19, Z+2       ; 0x0062\n"
        "    ldd r20, Z+5       ; 0x0064\n"
        "    ret                ; 0x0066\n"
    )
    db = AnalysisDB(mcu_type="atmega328p")
    _reg_fn(db, 0x0010, "fn_fp")
    _reg_fn(db, 0x0040, "fn_struct")
    _reg_fn(db, 0x0060, "fn_dyn")
    rep = StaticAnalysisPipeline().run(asm, db, mcu_type="atmega328p")
    assert rep.structs_found == 1  # Только 0x0120, стековый фрейм и dyn не создают struct
    types = {t["name"]: t["definition"] for t in db.list_resolved_types()}
    assert "sram_0120_t" in types
    sdef = types["sram_0120_t"]
    assert "uint16_t field_00;" in sdef
    assert "_pad_02[2]" in sdef
    assert "uint8_t field_04;" in sdef

    txt = db.render_annotated_asm(asm, verbosity="verbose")
    assert "стековый фрейм: 8 Б" in txt
    assert "local_1" in txt
    assert "g_struct_0120.field_00" in txt
    assert "ptr->field_05" in txt


def test_progmem_table_and_string_via_lpm(tmp_path: Path):
    blob = bytearray(b"\xFF" * 0x0240)
    seg7 = bytes([0x3F, 0x06, 0x5B, 0x4F, 0x66, 0x6D, 0x7D, 0x07])
    blob[0x0180 : 0x0180 + len(seg7)] = seg7
    msg = b"READY!\x00"
    blob[0x0200 : 0x0200 + len(msg)] = msg
    bin_path = tmp_path / "pgm.bin"
    bin_path.write_bytes(blob)
    insp = BinaryInspector.from_file(bin_path)

    asm = (
        "read_seg7:\n"
        "    ldi r30, 0x80      ; 0x0020\n"
        "    ldi r31, 0x01      ; 0x0022\n"
        "    add r30, r24       ; 0x0024\n"
        "    adc r31, r1        ; 0x0026\n"
        "    lpm r24, Z         ; 0x0028\n"
        "    ret                ; 0x002A\n"
        "\n"
        "read_msg:\n"
        "    ldi r30, 0x00      ; 0x0040\n"
        "    ldi r31, 0x02      ; 0x0042\n"
        "    lpm r24, Z+        ; 0x0044\n"
        "    ret                ; 0x0046\n"
    )
    db = AnalysisDB(mcu_type="atmega328p")
    _reg_fn(db, 0x0020, "read_seg7")
    _reg_fn(db, 0x0040, "read_msg")
    rep = StaticAnalysisPipeline().run(asm, db, mcu_type="atmega328p", inspector=insp)
    assert rep.progmem_tables_found == 1
    types = {t["name"]: t["definition"] for t in db.list_resolved_types()}
    assert "pgm_table_0180" in types
    assert "PROGMEM" in types["pgm_table_0180"] and "0x3F" in types["pgm_table_0180"]
    assert "pgm_table_0200" not in types  # строка, а не бинарная таблица
    assert any(x["kind"] == "data" for x in db.get_xrefs("0x0180"))
    assert any(x["kind"] == "string" for x in db.get_xrefs("0x0200"))


def test_c_skeleton_includes_types_progmem_and_prototypes():
    db = AnalysisDB(mcu_type="atmega328p")
    _reg_fn(db, 0x0020, "__vector_16")
    _reg_fn(db, 0x0040, "sub_0040")
    _reg_fn(db, 0x0060, "sub_0060")
    _reg_fn(db, 0x0080, "main")

    db.set_function_name(0x0040, "uart0_putc", layer="auto")
    db.set_function_summary(0x0040, "Отправка байта", prototype="void uart0_putc(uint8_t ch)", layer="auto")
    db.set_function_summary(0x0060, "Чтение АЦП", prototype="uint16_t sub_0060(void)", layer="auto")
    db.set_function_summary(0x0060, "Чтение АЦП", prototype="uint16_t sub_0060(uint8_t ch)", layer="user")

    db.define_type("sram_0120_t", "struct sram_0120_t {\n    uint16_t field_00;\n};", layer="auto")
    db.define_type("pgm_table_0180", "static const uint8_t pgm_table_0180[2] PROGMEM = { 0x3F, 0x06 };", layer="auto")
    db.set_variable_name(0x0120, "g_struct_0120", var_type="struct sram_0120_t", layer="auto")

    skel = generate_c_skeleton(db, mcu_type="atmega328p")
    assert "#include <avr/pgmspace.h>" in skel
    assert "struct sram_0120_t {" in skel
    assert "static const uint8_t pgm_table_0180[2] PROGMEM" in skel
    assert "struct sram_0120_t g_struct_0120;" in skel
    assert "static void uart0_putc(uint8_t ch);" in skel
    assert "static uint16_t sub_0060(uint8_t ch) {" in skel  # user победил auto
    assert "return 0;" in skel
    assert "ISR(__vector_16) {" in skel


def test_non_avr_and_oversized_function_safety():
    db = AnalysisDB(mcu_type="stm32f103c8")
    rep = StaticAnalysisPipeline().run("reset:\n    mov r0, #1 ; 0x08000000\n    bx lr ; 0x08000002\n", db, mcu_type="stm32f103c8")
    assert not rep.cancelled
    assert rep.switches_found == 0 and rep.structs_found == 0

    big = [SimpleNamespace(mnemonic="nop", operands=(), addr=i * 2, is_raw=False) for i in range(4200)]
    df = analyze_function_dataflow("0x0000", big, {})
    assert df.simplified is True
