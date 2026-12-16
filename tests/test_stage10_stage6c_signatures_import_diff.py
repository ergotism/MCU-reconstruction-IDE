"""Тесты Stage 6C: сигнатуры, импорт .elf/.map/.sym, парсеры ATDF/SVD, diff и вычитание скетча."""

from __future__ import annotations

import json
import os
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.analysis import (
    AnalysisDB,
    BinaryInspector,
    FunctionRecord,
    SignatureDatabase,
    StaticAnalysisPipeline,
    apply_imported_symbols,
    apply_subtraction_to_db,
    diff_disasm_functions,
    diff_firmware_files,
    generate_c_skeleton,
    import_symbols_file,
    load_device_description,
    parse_atdf,
    parse_elf_symbols,
    parse_map_symbols,
    parse_svd,
    parse_sym_symbols,
)
from core.analysis.avr_hardware_defs import COMMON_BIT_NAMES, get_hardware_defs


def _build_minimal_elf32(
    *,
    e_machine: int = 83,  # EM_AVR
    little_endian: bool = True,
    symbols: list[tuple[str, int, int, int, int]] = (),  # (name, val, size, st_info, shndx)
    sections: list[tuple[str, int, int]] = (),  # (name, sh_type, sh_addr)
) -> bytes:
    """Собирает валидный минимальный ELF32 с .shstrtab, .strtab и .symtab."""
    end = "<" if little_endian else ">"
    shstr = bytearray(b"\x00")
    shstr_offs: list[int] = [0]

    def _add_s(buf: bytearray, s: str) -> int:
        off = len(buf)
        buf.extend(s.encode("utf-8") + b"\x00")
        return off

    # Секции: 0=NULL, пользовательские, затем .strtab, .symtab, .shstrtab
    user_secs = list(sections)
    for nm, _, _ in user_secs:
        shstr_offs.append(_add_s(shstr, nm))
    idx_strtab = 1 + len(user_secs)
    idx_symtab = idx_strtab + 1
    idx_shstrtab = idx_symtab + 1
    off_name_str = _add_s(shstr, ".strtab")
    off_name_sym = _add_s(shstr, ".symtab")
    off_name_shstr = _add_s(shstr, ".shstrtab")

    strtab = bytearray(b"\x00")
    symtab = bytearray(b"\x00" * 16)  # STN_UNDEF
    for nm, val, sz, info, shndx in symbols:
        noff = _add_s(strtab, nm)
        symtab.extend(struct.pack(f"{end}IIIBBH", noff, val, sz, info, 0, shndx))

    ehdr_size = 52
    off_str = ehdr_size
    off_sym = off_str + len(strtab)
    off_shstr = off_sym + len(symtab)
    e_shoff = off_shstr + len(shstr)
    e_shnum = idx_shstrtab + 1

    e_ident = b"\x7fELF" + bytes([1, 1 if little_endian else 2, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        f"{end}HHIIIIIHHHHHH",
        2, e_machine, 1, 0, 0, e_shoff, 0, ehdr_size, 0, 0, 40, e_shnum, idx_shstrtab,
    )

    def _sh(nm_off: int, tp: int, addr: int, off: int, sz: int, link: int = 0, entsz: int = 0) -> bytes:
        return struct.pack(f"{end}IIIIIIIIII", nm_off, tp, 0, addr, off, sz, link, 0, 1, entsz)

    shdrs = bytearray()
    shdrs.extend(_sh(0, 0, 0, 0, 0))
    for i, (_nm, tp, addr) in enumerate(user_secs):
        shdrs.extend(_sh(shstr_offs[i + 1], tp, addr, 0, 0))
    shdrs.extend(_sh(off_name_str, 3, 0, off_str, len(strtab)))
    shdrs.extend(_sh(off_name_sym, 2, 0, off_sym, len(symtab), link=idx_strtab, entsz=16))
    shdrs.extend(_sh(off_name_shstr, 3, 0, off_shstr, len(shstr)))

    return bytes(ehdr + strtab + symtab + shstr + shdrs)


def test_signature_matching_mnemonic_bytes_and_json(tmp_path: Path):
    # Байты __tablejump2__: ee 0f ff 1f 05 90 f4 91 e0 2d 09 94
    blob = bytearray(b"\xFF" * 0x100)
    tj2 = bytes.fromhex("ee 0f ff 1f 05 90 f4 91 e0 2d 09 94")
    blob[0x20 : 0x20 + len(tj2)] = tj2
    fw = tmp_path / "sig.bin"
    fw.write_bytes(blob)
    insp = BinaryInspector.from_file(fw)

    asm = (
        "sub_0020:\n"
        "    lsl r30            ; 0x0020\n"
        "    rol r31            ; 0x0022\n"
        "    lpm r0, Z+         ; 0x0024\n"
        "    lpm r31, Z         ; 0x0026\n"
        "    mov r30, r0        ; 0x0028\n"
        "    ijmp               ; 0x002A\n"
        "\n"
        "sub_0040:\n"
        "    movw r30, r22      ; 0x0040\n"
        "    movw r26, r24      ; 0x0042\n"
        "    rjmp .+4           ; 0x0044\n"
        "    ld r0, Z+          ; 0x0046\n"
        "    st X+, r0          ; 0x0048\n"
        "    subi r20, 1        ; 0x004A\n"
        "    sbci r21, 0        ; 0x004C\n"
        "    brcc .-10          ; 0x004E\n"
        "    ret                ; 0x0050\n"
        "\n"
        "sub_0070:\n"
        "    in r18, 0x3f       ; 0x0070\n"
        "    cli                ; 0x0072\n"
        "    lds r22, 0x0104    ; 0x0074\n"
        "    lds r23, 0x0105    ; 0x0078\n"
        "    lds r24, 0x0106    ; 0x007C\n"
        "    lds r25, 0x0107    ; 0x0080\n"
        "    out 0x3f, r18      ; 0x0084\n"
        "    ret                ; 0x0086\n"
        "\n"
        "sub_00A0:\n"
        "    ldi r24, 0x2A      ; 0x00A0\n"
        "    swap r24           ; 0x00A2\n"
        "    ret                ; 0x00A4\n"
    )

    custom_json = tmp_path / "custom_sigs.json"
    custom_json.write_text(json.dumps({
        "signatures": [
            {
                "name": "my_magic_42",
                "prototype": "uint8_t my_magic_42(void)",
                "category": "custom",
                "description": "Пользовательская сигнатура",
                "mnemonic_seq": ["ldi r24, 42", "swap r24", "ret"],
                "priority": 40,
            }
        ]
    }), encoding="utf-8")
    sdb = SignatureDatabase.from_json_file(custom_json, include_builtin=True)

    db = AnalysisDB(mcu_type="atmega328p")
    rep = StaticAnalysisPipeline().run(asm, db, mcu_type="atmega328p", inspector=insp, signature_db=sdb)
    assert "signatures" in rep.passes_run
    assert len(rep.passes_run) == 7
    assert rep.signatures_matched == 4
    assert db.resolve_function_name(0x0020)["name"] == "__tablejump2__"
    assert db.resolve_function_name(0x0040)["name"] == "memcpy"
    assert db.resolve_function_name(0x0070)["name"] == "millis"
    assert db.resolve_function_name(0x00A0)["name"] == "my_magic_42"
    assert "void *memcpy(" in db.resolve_function_prototype(0x0040)["prototype"]

    skel = generate_c_skeleton(db, mcu_type="atmega328p")
    assert "static void * memcpy(" in skel or "static void *memcpy(" in skel
    assert "return 0;" in skel


def test_import_elf_avr_and_arm_and_layer_priority(tmp_path: Path):
    elf_avr = _build_minimal_elf32(
        e_machine=83,
        sections=[(".text", 1, 0), (".bss", 8, 0x00800100), (".eeprom", 1, 0x00810000), (".debug_info", 1, 0)],
        symbols=[
            ("setup", 0x00A4, 12, (1 << 4) | 2, 1),             # GLOBAL FUNC
            ("foo.isra.0", 0x00C0, 8, (0 << 4) | 2, 1),         # LOCAL FUNC (sanitized)
            ("timer0_millis", 0x00800104, 4, (1 << 4) | 1, 2),  # GLOBAL OBJECT in SRAM
            ("g_buf", 0x00800110, 16, (1 << 4) | 1, 2),         # array
            ("ee_cfg", 0x00810002, 2, (1 << 4) | 1, 3),         # EEPROM
            (".LBB0", 0x00A8, 0, 0, 1),                         # ignored
            ("dbg_sym", 0x0010, 0, 0, 4),                       # ignored (.debug_info)
        ],
    )
    elf_path = tmp_path / "fw.elf"
    elf_path.write_bytes(elf_avr)

    fmt, syms = import_symbols_file(elf_path, mcu_type="atmega328p")
    assert fmt == "elf"
    by_name = {s.name: s for s in syms}
    assert ".LBB0" not in by_name and "dbg_sym" not in by_name
    assert by_name["setup"].address == 0x00A4 and by_name["setup"].kind == "function"
    assert by_name["timer0_millis"].address == 0x0104 and by_name["timer0_millis"].space == "sram"
    assert by_name["ee_cfg"].address == 0x0002 and by_name["ee_cfg"].space == "eeprom"

    db = AnalysisDB(mcu_type="atmega328p")
    db.set_function_name(0x00A4, "user_setup", layer="user")
    rep = apply_imported_symbols(db, syms, source_name="fw.elf", fmt="elf")
    assert rep.functions_applied == 2
    assert rep.variables_applied == 3
    assert rep.shadowed_by_user == 1
    assert db.resolve_function_name(0x00A4)["name"] == "user_setup"  # user > imported
    assert db.resolve_function_name(0x00C0)["name"] == "foo_isra_0"
    assert db.resolve_function_name(0x00C0)["layer"] == "imported"

    skel = generate_c_skeleton(db, mcu_type="atmega328p")
    assert "uint8_t g_buf[16];" in skel
    assert "uint32_t timer0_millis;" in skel

    assert db.can_undo
    db.undo()
    assert db.resolve_function_name(0x00C0)["layer"] == "original"

    # ARM Thumb bit clearing
    elf_arm = _build_minimal_elf32(
        e_machine=40,
        sections=[(".text", 1, 0x08000000)],
        symbols=[("Reset_Handler", 0x08000101, 16, (1 << 4) | 2, 1), ("$t", 0x08000100, 0, 0, 1)],
    )
    arm_syms = parse_elf_symbols(elf_arm, is_avr=False)
    assert len(arm_syms) == 1 and arm_syms[0].address == 0x08000100


def test_import_elf_rejects_corrupt():
    with pytest.raises(ValueError):
        parse_elf_symbols(b"not an elf")
    # e_shoff вне файла
    bad = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8 + struct.pack("<HHIIIIIHHHHHH", 2, 83, 1, 0, 0, 999999, 0, 52, 0, 0, 40, 2, 1)
    with pytest.raises(ValueError):
        parse_elf_symbols(bad)


def test_import_map_and_sym_formats(tmp_path: Path):
    map_txt = (
        "Memory Configuration\n"
        "text 0x00000000 0x00008000\n"
        "Linker script and memory map\n"
        ".text 0x00000000 0x200\n"
        "                0x00000000000000b0                setup\n"
        "                0x00000000000000c0                loop\n"
        ".bss 0x00800100 0x10\n"
        "                0x0000000000800102                counter\n"
        "                0x0000000000800110                __bss_end\n"
        ".debug_line 0x00000000 0x50\n"
        "                0x0000000000000004                ignored_dbg\n"
        "Cross Reference Table\n"
        "                0x00000000000000ff                after_xref\n"
    )
    map_syms = parse_map_symbols(map_txt, is_avr=True)
    names = {s.name: (s.address, s.kind) for s in map_syms}
    assert names == {
        "setup": (0x00B0, "function"),
        "loop": (0x00C0, "function"),
        "counter": (0x0102, "global"),
    }

    sym_txt = (
        "# avr-nm output\n"
        "000000d0 00000018 T blink_led\n"
        "00800120 00000002 B led_state\n"
        "         U external_undef\n"
        "00000010 N debug_only\n"
        "0x00e0 = helper_fn ; inline note\n"
    )
    sym_p = tmp_path / "fw.sym"
    sym_p.write_text(sym_txt, encoding="utf-8")
    fmt, syms = import_symbols_file(sym_p, mcu_type="atmega328p")
    assert fmt == "sym"
    smap = {s.name: (s.address, s.size, s.kind) for s in syms}
    assert smap["blink_led"] == (0x00D0, 0x18, "function")
    assert smap["led_state"] == (0x0120, 2, "global")
    assert smap["helper_fn"] == (0x00E0, 0, "function")
    assert "debug_only" not in smap


def test_parse_atdf_and_pipeline_integration(tmp_path: Path):
    atdf_xml = b"""<?xml version="1.0" encoding="UTF-8"?>
<avr-tools-device-file>
  <devices>
    <device name="ATmega328P" architecture="AVR8">
      <address-spaces>
        <address-space id="prog">
          <memory-segment name="FLASH" type="flash" start="0x0000" size="0x8000"/>
        </address-space>
        <address-space id="data">
          <memory-segment name="IRAM" type="ram" start="0x0100" size="0x0800"/>
        </address-space>
      </address-spaces>
      <peripherals>
        <module name="CUSTOM_PERIPH">
          <instance name="CP0">
            <register-group name="CP0" name-in-module="CP_RG" offset="0x00"/>
          </instance>
        </module>
      </peripherals>
      <interrupts>
        <interrupt index="16" name="TIMER0_OVF" caption="Timer0 Overflow"/>
      </interrupts>
    </device>
  </devices>
  <modules>
    <module name="CUSTOM_PERIPH">
      <register-group name="CP_RG">
        <register name="CUSTOM_CTRL" offset="0x00D8" size="1" caption="Custom control">
          <bitfield name="CEN" mask="0x80" caption="Enable"/>
          <bitfield name="CMODE" mask="0x03" caption="Mode"/>
        </register>
        <register name="CUSTOM_CNT" offset="0x00DA" size="2" caption="Counter 16-bit"/>
      </register-group>
    </module>
  </modules>
</avr-tools-device-file>
"""
    p = tmp_path / "m328.atdf"
    p.write_bytes(atdf_xml)
    desc = load_device_description(p)
    assert desc.fmt == "atdf" and desc.name == "ATmega328P"
    assert desc.flash_size == 0x8000 and desc.sram_size == 0x0800
    assert 16 in desc.interrupts and desc.interrupts[16].name == "TIMER0_OVF"
    r_ctrl = desc.lookup_address(0xD8)
    assert r_ctrl is not None and r_ctrl.name == "CUSTOM_CTRL"
    assert desc.format_value(r_ctrl, 0x82) == "0x82 (CEN|CMODE=2)"
    assert desc.lookup_address(0xDA).name == "CUSTOM_CNTL"
    assert desc.lookup_address(0xDB).name == "CUSTOM_CNTH"

    # Убедимся, что глобальный COMMON_BIT_NAMES не мутируется
    base_hw = get_hardware_defs("atmega328p")
    merged = desc.merge_into_hardware_defs(base_hw)
    assert merged.lookup_mem(0xD8).name == "CUSTOM_CTRL"
    assert "CUSTOM_CTRL" not in COMMON_BIT_NAMES
    assert merged.bit_label(merged.lookup_mem(0xD8), 7) == "CEN"

    asm = "sub_0020:\n    ldi r24, 0x80 ; 0x0020\n    sts 0x00d8, r24 ; 0x0022\n    ret ; 0x0026\n"
    db = AnalysisDB(mcu_type="atmega328p")
    rep = StaticAnalysisPipeline().run(asm, db, mcu_type="atmega328p", device_desc=desc)
    assert rep.sfr_hits >= 1
    rendered = db.render_annotated_asm(asm, verbosity="compact")
    assert "CUSTOM_CTRL" in rendered and "CEN" in rendered


def test_parse_svd_derived_dim_fields_and_arm_mmio():
    svd_xml = b"""<?xml version="1.0" encoding="utf-8"?>
<device>
  <name>STM32F103</name>
  <cpu><name>CM3</name></cpu>
  <size>32</size>
  <peripherals>
    <peripheral>
      <name>GPIOA</name>
      <baseAddress>0x40010800</baseAddress>
      <interrupt><name>EXTI0</name><value>6</value></interrupt>
      <registers>
        <register>
          <name>ODR</name>
          <description>Port output data register</description>
          <addressOffset>0x0C</addressOffset>
          <fields>
            <field><name>ODR0</name><bitOffset>0</bitOffset><bitWidth>1</bitWidth></field>
            <field><name>ODR5</name><lsb>5</lsb><msb>5</msb></field>
            <field><name>HI</name><bitRange>[15:12]</bitRange></field>
          </fields>
        </register>
        <register>
          <dim>2</dim>
          <dimIncrement>4</dimIncrement>
          <name>CR%s</name>
          <addressOffset>0x00</addressOffset>
        </register>
      </registers>
    </peripheral>
    <peripheral derivedFrom="GPIOA">
      <name>GPIOB</name>
      <baseAddress>0x40010C00</baseAddress>
    </peripheral>
  </peripherals>
</device>
"""
    desc = parse_svd(svd_xml)
    assert desc.fmt == "svd" and desc.architecture == "arm"
    odr_a = desc.lookup_address(0x4001080C)
    odr_b = desc.lookup_address(0x40010C0C)
    assert odr_a is not None and odr_b is not None and odr_b.peripheral == "GPIOB"
    assert desc.lookup_address(0x40010804).name == "CR1"
    fmt_v = desc.format_value(odr_a, (1 << 5) | (3 << 12) | 1)
    assert "HI=3" in fmt_v and "ODR5" in fmt_v and "ODR0" in fmt_v

    arm_asm = (
        "reset_handler:\n"
        "    ldr r3, [pc, #8] ; 0x08000010 4001080c\n"
        "    ldr r2, =0x40010C0C ; 0x08000012\n"
        "    bx lr ; 0x08000014\n"
    )
    db = AnalysisDB(mcu_type="stm32f103c8")
    rep = StaticAnalysisPipeline().run(arm_asm, db, mcu_type="stm32f103c8", device_desc=desc)
    assert rep.sfr_hits == 2
    txt = db.render_annotated_asm(arm_asm, verbosity="compact")
    assert "GPIOA->ODR" in txt and "GPIOB->ODR" in txt


def test_device_desc_blocks_xxe_doctype():
    evil_atdf = b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><avr-tools-device-file/>'
    evil_svd = b'<!doctype device><device><name>X</name></device>'
    with pytest.raises(ValueError, match="DOCTYPE|ENTITY"):
        parse_atdf(evil_atdf)
    with pytest.raises(ValueError, match="DOCTYPE|ENTITY"):
        parse_svd(evil_svd)


def test_binary_diff_images_and_ignore_erased():
    base = bytes([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0xFF, 0xFF])
    targ = bytes([0x10, 0x21, 0x30, 0x41, 0x50, 0x60, 0xFF, 0xFF, 0xAA, 0xBB, 0xFF])
    rep = diff_firmware_files(base, targ, ignore_erased=True, merge_gap=2)
    assert rep.identical_bytes == 4
    assert rep.changed_bytes == 2
    assert rep.only_in_target == 2
    assert rep.erased_skipped == 3
    assert rep.similarity_pct == 50.0
    # 0x01 и 0x03 сливаются в один регион (gap=1 <= 2), 0x08..0x0A — added
    assert len(rep.regions) == 2
    assert rep.regions[0].kind == "changed" and rep.regions[0].start == 1 and rep.regions[0].end == 4
    assert rep.regions[1].kind == "added" and rep.regions[1].start == 8 and rep.regions[1].end == 10


def test_function_diff_and_empty_sketch_subtraction():
    base_asm = (
        "sub_0020:\n"
        "    in r18, 0x3f       ; 0x0020\n"
        "    cli                ; 0x0022\n"
        "    lds r22, 0x0104    ; 0x0024\n"
        "    lds r23, 0x0105    ; 0x0028\n"
        "    out 0x3f, r18      ; 0x002C\n"
        "    ret                ; 0x002E\n"
        "\n"
        "sub_0040:\n"
        "    ldi r24, 0x01      ; 0x0040\n"
        "    out 0x04, r24      ; 0x0042\n"
        "    out 0x05, r24      ; 0x0044\n"
        "    nop                ; 0x0046\n"
        "    nop                ; 0x0048\n"
        "    nop                ; 0x004A\n"
        "    nop                ; 0x004C\n"
        "    nop                ; 0x004E\n"
        "    ret                ; 0x0050\n"
    )
    # В целевой прошивке sub_0120 смещена и использует другой SRAM-адрес 0x0150, но логика 1-в-1!
    targ_asm = (
        "sub_0120:\n"
        "    in r18, 0x3f       ; 0x0120\n"
        "    cli                ; 0x0122\n"
        "    lds r22, 0x0150    ; 0x0124\n"
        "    lds r23, 0x0151    ; 0x0128\n"
        "    out 0x3f, r18      ; 0x012C\n"
        "    ret                ; 0x012E\n"
        "\n"
        "sub_0140:\n"
        "    ldi r24, 0x02      ; 0x0140\n"
        "    out 0x04, r24      ; 0x0142\n"
        "    out 0x05, r24      ; 0x0144\n"
        "    nop                ; 0x0146\n"
        "    nop                ; 0x0148\n"
        "    nop                ; 0x014A\n"
        "    nop                ; 0x014C\n"
        "    nop                ; 0x014E\n"
        "    ret                ; 0x0150\n"
        "\n"
        "sub_0200:\n"
        "    sbi 0x05, 5        ; 0x0200\n"
        "    rcall 0x0120       ; 0x0202\n"
        "    cbi 0x05, 5        ; 0x0204\n"
        "    ret                ; 0x0206\n"
    )
    base_db = AnalysisDB(mcu_type="atmega328p")
    base_db.functions["0x0020"] = FunctionRecord(address=0x0020, address_hex="0x0020", original_name="sub_0020")
    base_db.set_function_name(0x0020, "millis_helper", layer="imported")

    rep = diff_disasm_functions(base_asm, targ_asm, base_db=base_db, near_threshold=0.70)
    assert rep.exact_matches == 1
    assert rep.modified_matches == 1
    assert rep.user_unique == 1
    st_by_addr = {e.address_hex: e for e in rep.entries}
    assert st_by_addr["0x0120"].status == "base_exact"
    assert st_by_addr["0x0120"].matched_base_name == "millis_helper"
    assert st_by_addr["0x0140"].status == "modified"
    assert st_by_addr["0x0200"].status == "user_code"

    tdb = AnalysisDB(mcu_type="atmega328p")
    counts = apply_subtraction_to_db(tdb, rep, propagate_names=True)
    assert counts == {"base_exact": 1, "modified": 1, "user_code": 1, "renamed": 1}
    assert tdb.resolve_function_name(0x0120)["name"] == "millis_helper"
    assert "base_sketch" in tdb.functions["0x0120"].tags
    assert "user_code" in tdb.functions["0x0200"].tags
    tdb.undo()
    assert tdb.resolve_function_name(0x0120)["layer"] == "original"


def test_firmware_diff_dialog_smoke(tmp_path: Path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    PySide6 = pytest.importorskip("PySide6")
    _ = PySide6
    from PySide6.QtWidgets import QApplication
    from gui.widgets.firmware_diff_dialog import FirmwareDiffDialog

    app = QApplication.instance() or QApplication([])
    f1 = tmp_path / "a.bin"
    f2 = tmp_path / "b.bin"
    f1.write_bytes(b"\x01\x02\x03\x04")
    f2.write_bytes(b"\x01\x09\x03\x04")

    a_asm = tmp_path / "base.asm"
    a_asm.write_text("sub_0010:\n    nop ; 0x0010\n    ret ; 0x0012\n", encoding="utf-8")
    t_asm = "sub_0010:\n    nop ; 0x0010\n    ret ; 0x0012\nsub_0020:\n    sbi 0x05, 5 ; 0x0020\n    ret ; 0x0022\n"

    dlg = FirmwareDiffDialog(target_bin_path=f2, target_asm=t_asm)
    try:
        dlg.ed_base_bin.setText(str(f1))
        dlg.ed_base_asm.setText(str(a_asm))
        dlg.run_diff()
        assert dlg.tbl_bins.rowCount() == 1
        assert dlg.tbl_fns.rowCount() == 2
        dlg.cmb_filter.setCurrentIndex(1)  # Только пользовательский код
        assert dlg.tbl_fns.rowCount() == 1
        assert dlg.btn_apply.isEnabled()
    finally:
        dlg.close()
        dlg.deleteLater()
        app.processEvents()
