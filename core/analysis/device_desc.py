"""
Безопасная загрузка официальных описаний микроконтроллеров и периферии
в форматах **ATDF** (Microchip/Atmel AVR) и **CMSIS-SVD** (ARM Cortex-M / RISC-V)
(Stage 6C, без Qt, только stdlib Python).

Безопасность XML:
- Ограничение размера файла (`MAX_DESC_FILE_BYTES = 32 МБ`).
- Ограничение размера и глубины (в т.ч. `dim <= 256` для SVD-массивов регистров).
- Жёсткая блокировка `<!DOCTYPE` и `<!ENTITY` до вызова `ElementTree` (защита
  от XXE и XML-бомб / billion laughs).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from core.analysis.avr_hardware_defs import COMMON_BIT_NAMES, HardwareDefs, RegisterInfo

MAX_DESC_FILE_BYTES = 32 * 1024 * 1024  # 32 МБ
MAX_SVD_DIM = 256
_UNSAFE_XML_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_BITRANGE_RE = re.compile(r"^\[\s*(\d+)\s*:\s*(\d+)\s*\]$")
_PORT_REG_RE = re.compile(r"^(PIN|DDR|PORT)([A-L])$")


@dataclass(frozen=True)
class BitFieldDesc:
    name: str
    bit_offset: int
    bit_width: int = 1
    mask: int = 0
    description: str = ""

    def effective_mask(self) -> int:
        if self.mask:
            return self.mask
        return ((1 << max(1, self.bit_width)) - 1) << max(0, self.bit_offset)


@dataclass(frozen=True)
class RegisterDesc:
    name: str
    peripheral: str
    address: int
    offset: int
    size_bytes: int = 1
    access: str = ""
    description: str = ""
    bitfields: Tuple[BitFieldDesc, ...] = ()

    @property
    def full_name(self) -> str:
        if self.peripheral and not self.name.startswith(self.peripheral):
            return f"{self.peripheral}->{self.name}"
        return self.name


@dataclass(frozen=True)
class InterruptDesc:
    index: int
    name: str
    description: str = ""


@dataclass
class DeviceDescription:
    """Унифицированное представление описаний регистров из ATDF или SVD."""

    name: str
    fmt: str  # "atdf" | "svd"
    architecture: str = ""
    source_path: str = ""
    sram_start: int = 0
    sram_size: int = 0
    flash_size: int = 0
    eeprom_size: int = 0
    io_mem_offset: int = 0x20
    peripherals: List[str] = field(default_factory=list)
    registers: Dict[int, RegisterDesc] = field(default_factory=dict)
    interrupts: Dict[int, InterruptDesc] = field(default_factory=dict)

    def lookup_address(self, addr: int) -> Optional[RegisterDesc]:
        return self.registers.get(int(addr))

    def lookup_io(self, io_addr: int) -> Optional[RegisterDesc]:
        a = int(io_addr)
        if a in self.registers:
            return self.registers[a]
        if self.io_mem_offset:
            return self.registers.get(a + self.io_mem_offset)
        return None

    def format_value(self, reg: RegisterDesc, value: int) -> str:
        """Расшифровывает битовые поля регистра по описанию ATDF/SVD."""
        width_bits = max(8, min(64, reg.size_bytes * 8))
        mask_all = (1 << width_bits) - 1
        val = int(value) & mask_all
        hex_w = max(2, reg.size_bytes * 2)
        if not reg.bitfields or val == 0:
            return f"0x{val:0{hex_w}X}"
        parts: List[str] = []
        for bf in sorted(reg.bitfields, key=lambda f: (-f.bit_offset, f.name)):
            m = bf.effective_mask()
            fv = (val & m) >> bf.bit_offset
            if fv == 0:
                continue
            if bf.bit_width <= 1:
                parts.append(bf.name)
            else:
                parts.append(f"{bf.name}={fv}")
        return f"0x{val:0{hex_w}X} ({'|'.join(parts)})" if parts else f"0x{val:0{hex_w}X}"

    def merge_into_hardware_defs(self, base: HardwareDefs) -> HardwareDefs:
        """
        Возвращает копию `HardwareDefs`, дополненную регистрами и битами из ATDF/SVD.
        Уже существующие записи (с распиновкой Arduino/описаниями) сохраняют
        метаданные порта, а отсутствующие регистры добавляются.
        """
        merged = HardwareDefs(
            mcu_type=base.mcu_type or self.name.lower(),
            io_regs=dict(base.io_regs),
            mem_regs=dict(base.mem_regs),
            pin_map=dict(base.pin_map),
            extra_bit_names={k: dict(v) for k, v in base.extra_bit_names.items()},
            sram_start=base.sram_start or self.sram_start,
            sram_end=base.sram_end or (self.sram_start + self.sram_size if self.sram_size else 0),
            io_mem_offset=base.io_mem_offset,
        )
        if merged.sram_start == 0 and self.sram_start:
            merged.sram_start = self.sram_start
            merged.sram_end = self.sram_start + self.sram_size
        if self.fmt == "atdf" and self.architecture.upper() == "AVR8X":
            merged.io_mem_offset = 0x00

        for addr, rdesc in sorted(self.registers.items()):
            pm = _PORT_REG_RE.match(rdesc.name)
            pletter = pm.group(2) if pm else ""
            pkind = pm.group(1) if pm else ""
            rinfo = RegisterInfo(
                name=rdesc.name,
                desc=rdesc.description[:120],
                peripheral=rdesc.peripheral.lower(),
                verbose_only=(rdesc.name in ("SREG", "SPL", "SPH", "RAMPZ", "EIND")),
                port_letter=pletter,
                port_kind=pkind,
            )
            if merged.io_mem_offset and merged.io_mem_offset <= addr < merged.io_mem_offset + 0x40:
                io_a = addr - merged.io_mem_offset
                merged.io_regs.setdefault(io_a, rinfo)
            else:
                merged.mem_regs.setdefault(addr, rinfo)
            # Дополняем единичные биты в экземпляр `merged.extra_bit_names` (не мутируя глобальный словарь)
            if rdesc.bitfields and rdesc.name not in COMMON_BIT_NAMES:
                bmap = {
                    bf.bit_offset: bf.name
                    for bf in rdesc.bitfields
                    if bf.bit_width == 1 and 0 <= bf.bit_offset < 8
                }
                if bmap:
                    merged.extra_bit_names.setdefault(rdesc.name, bmap)
        return merged

    def format_summary(self) -> str:
        mem_parts: List[str] = []
        if self.flash_size:
            mem_parts.append(f"Flash={self.flash_size // 1024} КБ")
        if self.sram_size:
            mem_parts.append(f"SRAM={self.sram_size} Б @ 0x{self.sram_start:04X}")
        if self.eeprom_size:
            mem_parts.append(f"EEPROM={self.eeprom_size} Б")
        mem_s = f" ({', '.join(mem_parts)})" if mem_parts else ""
        return (
            f"Описание МК ({self.fmt.upper()}): {self.name} [{self.architecture or 'unknown'}]{mem_s} — "
            f"периферии: {len(self.peripherals)}, регистров: {len(self.registers)}, "
            f"прерываний: {len(self.interrupts)}"
        )


def _parse_int_opt(val: Optional[str]) -> Optional[int]:
    if val is None:
        return None
    s = str(val).strip()
    if not s:
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _clean_text(text: Optional[str]) -> str:
    return " ".join(str(text or "").split())


def _safe_parse_xml(raw: bytes) -> ET.Element:
    if len(raw) > MAX_DESC_FILE_BYTES:
        raise ValueError(f"XML-файл описания слишком велик ({len(raw)} Б > {MAX_DESC_FILE_BYTES} Б).")
    if _UNSAFE_XML_RE.search(raw[:65536]) or _UNSAFE_XML_RE.search(raw):
        raise ValueError("XML-файл содержит запрещённые объявления DOCTYPE/ENTITY (защита от XXE).")
    try:
        return ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f"Ошибка синтаксиса XML: {exc}") from exc


def _mask_to_offset_width(mask: int) -> Tuple[int, int]:
    if mask <= 0:
        return 0, 1
    lsb = (mask & -mask).bit_length() - 1
    shifted = mask >> lsb
    width = shifted.bit_length()
    return lsb, width


def parse_atdf(raw: bytes, *, source_path: str = "") -> DeviceDescription:
    """Разбирает Microchip/Atmel ATDF XML."""
    root = _safe_parse_xml(raw)
    dev_el = None
    for el in root.iter():
        if _strip_ns(el.tag) == "device":
            dev_el = el
            break
    if dev_el is None:
        raise ValueError("В ATDF-файле не найден элемент <device>.")

    dev_name = (dev_el.attrib.get("name") or "AVR").strip()
    arch = (dev_el.attrib.get("architecture") or "AVR8").strip()
    io_off = 0x00 if arch.upper() == "AVR8X" else 0x20

    desc = DeviceDescription(
        name=dev_name,
        fmt="atdf",
        architecture=arch,
        source_path=source_path,
        io_mem_offset=io_off,
    )

    # 1) Address spaces
    for el in dev_el.iter():
        if _strip_ns(el.tag) != "memory-segment":
            continue
        seg_name = (el.attrib.get("name") or "").upper()
        seg_type = (el.attrib.get("type") or "").lower()
        start = _parse_int_opt(el.attrib.get("start")) or 0
        size = _parse_int_opt(el.attrib.get("size")) or 0
        if seg_type == "ram" or "SRAM" in seg_name or seg_name == "IRAM":
            if size > desc.sram_size:
                desc.sram_start = start
                desc.sram_size = size
        elif seg_type == "flash" and ("FLASH" in seg_name or "PROGMEM" in seg_name or "APP" in seg_name):
            desc.flash_size = max(desc.flash_size, size)
        elif seg_type == "eeprom":
            desc.eeprom_size = max(desc.eeprom_size, size)

    # 2) Modules -> register-groups -> registers
    # (module_name, reg_group_name) -> list of (reg_name, offset, size, caption, bitfields)
    reg_groups: Dict[Tuple[str, str], List[Tuple[str, int, int, str, Tuple[BitFieldDesc, ...]]]] = {}
    for mod in root.iter():
        if _strip_ns(mod.tag) != "module":
            continue
        mname = (mod.attrib.get("name") or "").strip()
        if not mname:
            continue
        for rg in list(mod):
            if _strip_ns(rg.tag) != "register-group":
                continue
            rg_name = (rg.attrib.get("name") or "").strip()
            regs_in_grp: List[Tuple[str, int, int, str, Tuple[BitFieldDesc, ...]]] = []
            for reg in list(rg):
                if _strip_ns(reg.tag) != "register":
                    continue
                rname = (reg.attrib.get("name") or "").strip()
                roff = _parse_int_opt(reg.attrib.get("offset"))
                if not rname or roff is None:
                    continue
                rsize = max(1, _parse_int_opt(reg.attrib.get("size")) or 1)
                rcap = _clean_text(reg.attrib.get("caption"))
                bfs: List[BitFieldDesc] = []
                for bf in list(reg):
                    if _strip_ns(bf.tag) != "bitfield":
                        continue
                    bname = (bf.attrib.get("name") or "").strip()
                    bmask = _parse_int_opt(bf.attrib.get("mask")) or 0
                    if bname and bmask:
                        boff, bw = _mask_to_offset_width(bmask)
                        bfs.append(BitFieldDesc(
                            name=bname, bit_offset=boff, bit_width=bw, mask=bmask,
                            description=_clean_text(bf.attrib.get("caption")),
                        ))
                regs_in_grp.append((rname, roff, rsize, rcap, tuple(bfs)))
            if regs_in_grp:
                reg_groups[(mname, rg_name)] = regs_in_grp

    # 3) Peripherals -> instances -> register-group base offset
    periph_set: set[str] = set()
    periph_el = None
    for ch in list(dev_el):
        if _strip_ns(ch.tag) == "peripherals":
            periph_el = ch
            break
    if periph_el is not None:
        for mod in list(periph_el):
            if _strip_ns(mod.tag) != "module":
                continue
            mname = (mod.attrib.get("name") or "").strip()
            for inst in list(mod):
                if _strip_ns(inst.tag) != "instance":
                    continue
                iname = (inst.attrib.get("name") or mname).strip()
                periph_set.add(iname)
                for rg_ref in list(inst):
                    if _strip_ns(rg_ref.tag) != "register-group":
                        continue
                    ref_name = (rg_ref.attrib.get("name-in-module") or rg_ref.attrib.get("name") or "").strip()
                    base_off = _parse_int_opt(rg_ref.attrib.get("offset")) or 0
                    grp = reg_groups.get((mname, ref_name), ())
                    for rname, roff, rsize, rcap, bfs in grp:
                        abs_addr = base_off + roff
                        if rsize == 2 and arch.upper() != "AVR8X":
                            desc.registers.setdefault(abs_addr, RegisterDesc(f"{rname}L", iname, abs_addr, roff, 1, description=f"{rcap} (Low)".strip()))
                            desc.registers.setdefault(abs_addr + 1, RegisterDesc(f"{rname}H", iname, abs_addr + 1, roff + 1, 1, description=f"{rcap} (High)".strip()))
                        else:
                            full_rname = f"{iname}_{rname}" if (arch.upper() == "AVR8X" and base_off) else rname
                            desc.registers.setdefault(abs_addr, RegisterDesc(full_rname, iname, abs_addr, roff, rsize, description=rcap, bitfields=bfs))

    # 4) Interrupts
    for el in dev_el.iter():
        if _strip_ns(el.tag) != "interrupt":
            continue
        idx = _parse_int_opt(el.attrib.get("index"))
        nm = (el.attrib.get("name") or "").strip()
        if idx is not None and nm:
            desc.interrupts[idx] = InterruptDesc(index=idx, name=nm, description=_clean_text(el.attrib.get("caption")))

    desc.peripherals = sorted(periph_set)
    return desc


def _child_text(el: ET.Element, name: str) -> str:
    for ch in list(el):
        if _strip_ns(ch.tag) == name:
            return (ch.text or "").strip()
    return ""


def _parse_svd_fields(reg_el: ET.Element) -> Tuple[BitFieldDesc, ...]:
    fields_el = None
    for ch in list(reg_el):
        if _strip_ns(ch.tag) == "fields":
            fields_el = ch
            break
    if fields_el is None:
        return ()
    out: List[BitFieldDesc] = []
    for f in list(fields_el):
        if _strip_ns(f.tag) != "field":
            continue
        fname = _child_text(f, "name")
        if not fname:
            continue
        fdesc = _clean_text(_child_text(f, "description"))
        boff = _parse_int_opt(_child_text(f, "bitOffset"))
        bw = _parse_int_opt(_child_text(f, "bitWidth"))
        if boff is None:
            lsb = _parse_int_opt(_child_text(f, "lsb"))
            msb = _parse_int_opt(_child_text(f, "msb"))
            if lsb is not None and msb is not None and msb >= lsb:
                boff = lsb
                bw = msb - lsb + 1
        if boff is None:
            br = _child_text(f, "bitRange")
            mbr = _BITRANGE_RE.match(br)
            if mbr:
                msb, lsb = int(mbr.group(1)), int(mbr.group(2))
                if msb >= lsb:
                    boff = lsb
                    bw = msb - lsb + 1
        if boff is None:
            continue
        bw = max(1, bw or 1)
        out.append(BitFieldDesc(name=fname, bit_offset=boff, bit_width=bw, description=fdesc))
    return tuple(out)


def _parse_svd_registers(regs_el: Optional[ET.Element], default_size_bits: int) -> List[Tuple[str, int, int, str, str, Tuple[BitFieldDesc, ...]]]:
    if regs_el is None:
        return []
    out: List[Tuple[str, int, int, str, str, Tuple[BitFieldDesc, ...]]] = []
    for ch in list(regs_el):
        tag = _strip_ns(ch.tag)
        if tag == "cluster":
            cname = _child_text(ch, "name") or ""
            coff = _parse_int_opt(_child_text(ch, "addressOffset")) or 0
            sub = _parse_svd_registers(ch, default_size_bits)
            for rn, ro, rsz, racc, rdesc, rbf in sub:
                out.append((f"{cname}_{rn}" if cname else rn, coff + ro, rsz, racc, rdesc, rbf))
            continue
        if tag != "register":
            continue
        rname = _child_text(ch, "name")
        roff = _parse_int_opt(_child_text(ch, "addressOffset"))
        if not rname or roff is None:
            continue
        size_bits = _parse_int_opt(_child_text(ch, "size")) or default_size_bits
        size_bytes = max(1, size_bits // 8)
        access = _child_text(ch, "access")
        rdesc = _clean_text(_child_text(ch, "description"))
        bfs = _parse_svd_fields(ch)
        dim = _parse_int_opt(_child_text(ch, "dim"))
        dim_inc = _parse_int_opt(_child_text(ch, "dimIncrement"))
        if dim and dim > 1 and dim_inc is not None:
            cnt = min(dim, MAX_SVD_DIM)
            for k in range(cnt):
                nm_k = rname.replace("%s", str(k)) if "%s" in rname else f"{rname}{k}"
                out.append((nm_k, roff + k * dim_inc, size_bytes, access, rdesc, bfs))
        else:
            out.append((rname, roff, size_bytes, access, rdesc, bfs))
    return out


def parse_svd(raw: bytes, *, source_path: str = "") -> DeviceDescription:
    """Разбирает CMSIS-SVD XML (ARM Cortex-M / RISC-V) с поддержкой `derivedFrom`."""
    root = _safe_parse_xml(raw)
    if _strip_ns(root.tag) != "device":
        raise ValueError("Корневой элемент SVD-файла должен быть <device>.")

    dev_name = _child_text(root, "name") or "MCU"
    cpu_name = ""
    for ch in list(root):
        if _strip_ns(ch.tag) == "cpu":
            cpu_name = _child_text(ch, "name")
            break
    default_size = _parse_int_opt(_child_text(root, "size")) or 32
    arch = "arm" if cpu_name.upper().startswith("CM") else ("riscv" if "RV" in cpu_name.upper() else (cpu_name or "svd"))

    desc = DeviceDescription(
        name=dev_name,
        fmt="svd",
        architecture=arch,
        source_path=source_path,
        io_mem_offset=0,
    )

    periphs_el = None
    for ch in list(root):
        if _strip_ns(ch.tag) == "peripherals":
            periphs_el = ch
            break
    if periphs_el is None:
        return desc

    # Храним разобранные списки регистров периферии для `derivedFrom`
    periph_regs: Dict[str, List[Tuple[str, int, int, str, str, Tuple[BitFieldDesc, ...]]]] = {}
    periph_entries: List[Tuple[str, int, str, List[Tuple[str, int, int, str, str, Tuple[BitFieldDesc, ...]]]]] = []

    for p in list(periphs_el):
        if _strip_ns(p.tag) != "peripheral":
            continue
        pname = _child_text(p, "name")
        base_addr = _parse_int_opt(_child_text(p, "baseAddress"))
        if not pname or base_addr is None:
            continue
        derived = (p.attrib.get("derivedFrom") or "").strip()
        p_size = _parse_int_opt(_child_text(p, "size")) or default_size
        regs_el = None
        for ch in list(p):
            if _strip_ns(ch.tag) == "registers":
                regs_el = ch
            elif _strip_ns(ch.tag) == "interrupt":
                inum = _parse_int_opt(_child_text(ch, "value"))
                inm = _child_text(ch, "name")
                if inum is not None and inm:
                    desc.interrupts[inum] = InterruptDesc(inum, inm, _clean_text(_child_text(ch, "description")))
        own_regs = _parse_svd_registers(regs_el, p_size)
        periph_regs[pname] = own_regs
        periph_entries.append((pname, base_addr, derived, own_regs))
        desc.peripherals.append(pname)

    for pname, base_addr, derived, own_regs in periph_entries:
        eff_regs = own_regs
        if derived and not own_regs:
            eff_regs = periph_regs.get(derived, [])
        elif derived and own_regs:
            by_name = {r[0]: r for r in periph_regs.get(derived, [])}
            for r in own_regs:
                by_name[r[0]] = r
            eff_regs = list(by_name.values())
        for rname, roff, rsz, racc, rdesc, rbf in eff_regs:
            abs_addr = base_addr + roff
            desc.registers.setdefault(
                abs_addr,
                RegisterDesc(rname, pname, abs_addr, roff, rsz, racc, rdesc, rbf),
            )

    desc.peripherals.sort()
    return desc


def load_device_description(path: str | Path) -> DeviceDescription:
    """Автоматически определяет ATDF или SVD и безопасно загружает описание МК."""
    p = Path(path)
    sz = p.stat().st_size
    if sz > MAX_DESC_FILE_BYTES:
        raise ValueError(f"Файл описания слишком велик ({sz} Б > {MAX_DESC_FILE_BYTES} Б).")
    raw = p.read_bytes()
    ext = p.suffix.lower()
    if ext == ".atdf":
        return parse_atdf(raw, source_path=str(p))
    if ext == ".svd":
        return parse_svd(raw, source_path=str(p))
    head = raw[:2048].decode("utf-8", errors="ignore")
    if "<avr-tools-device-file" in head:
        return parse_atdf(raw, source_path=str(p))
    if "<device" in head:
        return parse_svd(raw, source_path=str(p))
    raise ValueError(f"Не удалось определить формат описания (ожидается ATDF или SVD): {p.name}")
