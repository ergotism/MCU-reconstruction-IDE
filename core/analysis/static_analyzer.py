"""
Конвейер детерминированного статического анализа прошивок (без AI, Stage 6A).

Архитектура:
- Независимые проходы (`AnalysisPass`), работающие с общим `AnalysisContext`.
- Все результаты записываются **одной транзакцией** в слой `"auto"` `AnalysisDB`
  (`user > imported > ai > auto`), поэтому ручные правки и результаты ИИ не
  перезаписываются, а весь запуск откатывается одним `undo()`.
- Исходный `firmware.asm` на диске никогда не изменяется (bit-exact round-trip сохранён).
- На Stage 6A реализованы:
  1. `HardwareSfrPass` — расшифровка AVR SFR/MMIO, битов и пинов Arduino.
  2. `XrefsAndSymbolsPass` — Xrefs (`call`/`jump`/`read`/`write`), SRAM-переменные,
     16-битные пары и флаг `volatile` при доступе из `ISR_*`.
  3. `IdiomsAndStringsPass` — критические секции, `cli`/`sei`/`wdr`/`sleep`/`reti`,
     `lpm`/`__zero_reg__`, прологи/эпилоги и привязка строк из `BinaryInspector`.
  4. `FunctionsAndFindingsPass` — CRT-паттерны, оценка baudrate UART из `UBRR` и
     `F_CPU`, оценка задержек `sbiw+brne`, именование `sub_*` по периферии,
     сводки функций с Xrefs и базовый аудит (гонки ISR, `sei` в ISR, WDT).
"""

from __future__ import annotations

import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from core.analysis.analysis_db import (
    AnalysisDB,
    CommentKind,
    CommentVerbosity,
    FunctionRecord,
    is_valid_identifier,
    normalize_address,
)
from core.analysis.avr_hardware_defs import HardwareDefs, RegisterInfo, get_hardware_defs
from core.analysis.binary_inspector import BinaryInspector
from core.mcu_profiles import get_mcu_profile

_LABEL_RE = re.compile(r"^\s*([A-Za-z_.][A-Za-z0-9_.]*):(?:\s*(;.*))?$")
_ADDR_RE = re.compile(r";\s*0x([0-9a-fA-F]+)\b")
_RAW_BYTE_RE = re.compile(r"^\s*\.byte\s+(.+)$", re.IGNORECASE)
_ALL_FF_RE = re.compile(r"^(?:0x[fF]{2}\s*,?\s*)+$")
_INSN_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]*)(?:\s+(.*))?$")
_NUM_RE = re.compile(r"^(?:0x([0-9a-fA-F]+)|0b([01]+)|([0-9]+))$")
_SECTION_RE = re.compile(r"^\s*(?:;\s*@section|\.section)\s+(\.[A-Za-z0-9_]+)")
_HEX_TOKEN_RE = re.compile(r"\b0x([0-9a-fA-F]+)\b")
_IDENT_TOKEN_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
_REG_RE = re.compile(r"^r([0-9]|[12][0-9]|3[01])$", re.IGNORECASE)

_CALL_MNEMS = frozenset({"call", "rcall", "bl", "blx", "jal", "jalr"})
_JUMP_MNEMS = frozenset({"jmp", "rjmp", "b", "j"})
_STD_BAUDS = (300, 600, 1200, 2400, 4800, 9600, 14400, 19200, 28800, 38400, 57600, 74880, 115200, 230400, 250000, 500000, 1000000)


class AnalysisCancelled(RuntimeError):
    """Исключение при штатной отмене фонового автоанализа пользователем."""


def _parse_int(token: str) -> Optional[int]:
    t = (token or "").strip()
    m = _NUM_RE.match(t)
    if not m:
        return None
    if m.group(1) is not None:
        return int(m.group(1), 16)
    if m.group(2) is not None:
        return int(m.group(2), 2)
    return int(m.group(3), 10)


def _reg_num(token: str) -> Optional[int]:
    m = _REG_RE.match((token or "").strip())
    return int(m.group(1)) if m else None


def _is_branch(mnem: str) -> bool:
    return mnem in _JUMP_MNEMS or (mnem.startswith("br") and mnem != "break") or mnem.startswith(("b.", "beq", "bne", "blt", "bge"))


@dataclass
class ParsedInsn:
    line_no: int
    addr: int
    addr_hex: str
    mnemonic: str
    ops_raw: str
    operands: Tuple[str, ...]
    comment: str
    func_name: str
    func_addr_hex: str
    section: str
    is_raw: bool = False


@dataclass
class SramAccessStats:
    addr: int
    addr_hex: str
    readers: Set[str] = field(default_factory=set)
    writers: Set[str] = field(default_factory=set)
    isr_readers: Set[str] = field(default_factory=set)
    isr_writers: Set[str] = field(default_factory=set)
    read_count: int = 0
    write_count: int = 0
    contexts: Set[str] = field(default_factory=set)  # uart0, timer0, adc, ...
    width_bytes: int = 1
    part_of_addr: Optional[int] = None  # старший байт 16-битной пары

    @property
    def is_isr_shared(self) -> bool:
        has_isr = bool(self.isr_readers or self.isr_writers)
        has_main = bool((self.readers - self.isr_readers) or (self.writers - self.isr_writers))
        return has_isr and has_main


@dataclass
class StaticAnalysisReport:
    mcu_type: str
    architecture: str
    f_cpu: int
    passes_run: List[str] = field(default_factory=list)
    instructions_parsed: int = 0
    skipped_ff_insns: int = 0
    sfr_hits: int = 0
    sfr_masks_decoded: int = 0
    functions_total: int = 0
    functions_renamed: int = 0
    signatures_matched: int = 0
    prototypes_inferred: int = 0
    symbols_added: int = 0
    comments_added: int = 0
    comments_compact: int = 0
    comments_verbose: int = 0
    findings_added: int = 0
    xrefs_targets: int = 0
    xrefs_total: int = 0
    strings_linked: int = 0
    switches_found: int = 0
    structs_found: int = 0
    progmem_tables_found: int = 0
    busy_waits_found: int = 0
    elapsed_s: float = 0.0
    cancelled: bool = False

    def format_summary(self) -> str:
        lines = [
            f"Статический автоанализ (без AI) — {self.mcu_type} ({self.architecture}, {self.f_cpu} Гц)",
            f"Проходы: {', '.join(self.passes_run) or 'нет'} | время: {self.elapsed_s:.2f} с",
            f"Инструкций разобрано: {self.instructions_parsed} (пропущено 0xFF-пустот: {self.skipped_ff_insns})",
            f"SFR/регистров расшифровано: {self.sfr_hits} (масок: {self.sfr_masks_decoded}) | строк привязано: {self.strings_linked}",
            f"Функций переименовано: {self.functions_renamed} / {self.functions_total} | сигнатур: {self.signatures_matched} | прототипов ABI: {self.prototypes_inferred}",
            f"Переменных (SRAM): {self.symbols_added} | структур: {self.structs_found} | PROGMEM-таблиц: {self.progmem_tables_found}",
            f"Конструкций switch: {self.switches_found} | циклов ожидания (polling/halt): {self.busy_waits_found}",
            f"Комментариев: {self.comments_added} (компактных: {self.comments_compact}, подробных: {self.comments_verbose})",
            f"Xrefs: {self.xrefs_total} ссылок на {self.xrefs_targets} целей | находок: {self.findings_added}",
        ]
        if self.cancelled:
            lines.append("⚠ Анализ был прерван пользователем.")
        return "\n".join(lines)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mcu_type": self.mcu_type,
            "architecture": self.architecture,
            "f_cpu": self.f_cpu,
            "passes_run": list(self.passes_run),
            "instructions_parsed": self.instructions_parsed,
            "skipped_ff_insns": self.skipped_ff_insns,
            "sfr_hits": self.sfr_hits,
            "sfr_masks_decoded": self.sfr_masks_decoded,
            "functions_total": self.functions_total,
            "functions_renamed": self.functions_renamed,
            "signatures_matched": self.signatures_matched,
            "prototypes_inferred": self.prototypes_inferred,
            "symbols_added": self.symbols_added,
            "comments_added": self.comments_added,
            "comments_compact": self.comments_compact,
            "comments_verbose": self.comments_verbose,
            "findings_added": self.findings_added,
            "xrefs_targets": self.xrefs_targets,
            "xrefs_total": self.xrefs_total,
            "strings_linked": self.strings_linked,
            "switches_found": self.switches_found,
            "structs_found": self.structs_found,
            "progmem_tables_found": self.progmem_tables_found,
            "busy_waits_found": self.busy_waits_found,
            "elapsed_s": round(self.elapsed_s, 3),
            "cancelled": self.cancelled,
        }


@dataclass
class _PendingComment:
    parts: List[str] = field(default_factory=list)
    verbosity: CommentVerbosity = "verbose"  # compact перевешивает verbose


class AnalysisContext:
    """Общее рабочее состояние, передаваемое между проходами конвейера."""

    def __init__(
        self,
        raw_asm: str,
        db: AnalysisDB,
        *,
        mcu_type: str,
        architecture: str,
        f_cpu: int,
        hw_defs: HardwareDefs,
        inspector: Optional[BinaryInspector] = None,
        device_desc: Optional[Any] = None,
        signature_db: Optional[Any] = None,
        cancel_check: Optional[Callable[[], bool]] = None,
        progress_cb: Optional[Callable[[str], None]] = None,
    ):
        self.raw_asm = raw_asm
        self.db = db
        self.mcu_type = mcu_type
        self.architecture = architecture
        self.f_cpu = f_cpu
        self.hw_defs = hw_defs
        self.inspector = inspector
        self.device_desc = device_desc
        self.signature_db = signature_db
        self.cancel_check = cancel_check
        self.progress_cb = progress_cb

        self.instructions: List[ParsedInsn] = []
        self.addr_to_insn: Dict[int, ParsedInsn] = {}
        self.code_addrs: Set[int] = set()
        self.label_to_addr: Dict[str, str] = {}
        self.func_insns: Dict[str, List[ParsedInsn]] = defaultdict(list)
        self.func_name_by_addr: Dict[str, str] = {}
        self.skipped_ff_insns: int = 0

        # Промежуточные структуры
        self.comments: Dict[Tuple[str, CommentKind], _PendingComment] = {}
        self.xrefs: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        self._xref_seen: Set[Tuple[str, str, str]] = set()
        self.sram: Dict[int, SramAccessStats] = {}
        self.func_peripherals: Dict[str, Counter[str]] = defaultdict(Counter)
        self.func_reg_ops: Dict[str, Dict[str, Set[str]]] = defaultdict(lambda: defaultdict(set))
        self.func_strings: Dict[str, List[str]] = defaultdict(list)
        self.func_has_cli: Set[str] = set()
        self.func_has_sei_addrs: Dict[str, List[str]] = defaultdict(list)
        self.wdt_used_anywhere: bool = False
        self.crit_section_addrs: Set[str] = set()
        self.sfr_hits: int = 0
        self.sfr_masks_decoded: int = 0
        self.strings_linked: int = 0
        self.string_by_addr: Dict[int, str] = {}

        # Структуры Stage 6B/6C (Data-Flow, ABI, switch, struct, PROGMEM, сигнатуры)
        self.func_df: Dict[str, Any] = {}
        self.func_signatures: Dict[str, Any] = {}
        self.func_sig_matches: Dict[str, Any] = {}
        self.func_df_baud: Dict[str, Tuple[int, int]] = {}
        self.func_df_delay_ms: Dict[str, float] = {}
        self.func_extra_tags: Dict[str, List[str]] = defaultdict(list)
        self.switch_table_addrs: Set[int] = set()
        self.switches_found: int = 0
        self.structs_found: int = 0
        self.progmem_tables_found: int = 0
        self.busy_waits_found: int = 0
        self.signatures_matched: int = 0

        # Отложенные записи в AnalysisDB (слой "auto")
        self.pending_func_names: Dict[str, Tuple[str, str]] = {}     # addr_hex -> (name, rationale)
        self.pending_func_summaries: Dict[str, Tuple[str, List[str]]] = {}  # addr_hex -> (summary, tags)
        self.pending_symbols: Dict[int, Tuple[str, str, str]] = {}   # addr -> (name, var_type, rationale)
        self.pending_types: Dict[str, Tuple[str, str]] = {}          # name -> (definition, rationale)
        self.pending_findings: List[Tuple[str, str, str, str]] = []  # (addr_hex, sev, category, desc)

    def check_cancelled(self) -> None:
        if self.cancel_check and self.cancel_check():
            raise AnalysisCancelled("Отменено пользователем.")

    def emit_progress(self, msg: str) -> None:
        if self.progress_cb:
            try:
                self.progress_cb(msg)
            except Exception:
                pass

    def add_comment(
        self,
        addr_hex: str,
        text: str,
        *,
        kind: CommentKind = "eol",
        verbosity: CommentVerbosity = "compact",
    ) -> None:
        clean = " ".join(str(text).split()) if kind == "eol" else str(text).strip()
        if not clean:
            return
        key = (addr_hex, kind)
        pc = self.comments.get(key)
        # One DB record per address/kind/layer cannot hold both verbosity levels.
        # Keep the compact text concise and put the extra explanation on its
        # own detail record, rendered only by the verbose ASM overlay.
        if kind == "eol" and pc is not None and pc.verbosity != verbosity:
            if verbosity == "compact":
                detail = self.comments.get((addr_hex, "detail"))
                if detail is None:
                    self.comments[(addr_hex, "detail")] = pc
                else:
                    for part in pc.parts:
                        if part not in detail.parts:
                            detail.parts.append(part)
                self.comments[key] = _PendingComment(parts=[clean], verbosity="compact")
                return
            key = (addr_hex, "detail")
            pc = self.comments.get(key)
        if pc is None:
            pc = _PendingComment(parts=[clean], verbosity=verbosity)
            self.comments[key] = pc
            return
        if clean not in pc.parts:
            pc.parts.append(clean)
        if verbosity == "compact":
            pc.verbosity = "compact"

    def add_xref(self, target_addr_hex: str, from_addr_hex: str, kind: str, from_func: str) -> None:
        sig = (target_addr_hex, from_addr_hex, kind)
        if sig in self._xref_seen:
            return
        self._xref_seen.add(sig)
        self.xrefs[target_addr_hex].append({
            "from_addr": from_addr_hex,
            "kind": kind,
            "from_func": from_func,
        })

    def get_sram(self, addr: int) -> SramAccessStats:
        st = self.sram.get(addr)
        if st is None:
            _, ah = normalize_address(addr)
            st = SramAccessStats(addr=addr, addr_hex=ah)
            self.sram[addr] = st
        return st


def _parse_asm_into_context(ctx: AnalysisContext) -> None:
    """Линейно парсит GNU ASM с пропуском пустых 0xFF-блоков."""
    known_fn_names: Dict[str, str] = {
        fn.original_name: fn.address_hex for fn in ctx.db.functions.values()
    }
    cur_section = ".text"
    cur_fn_name = ""
    cur_fn_addr = ""
    pending_labels: List[str] = []

    for line_no, raw_line in enumerate(ctx.raw_asm.splitlines(), start=1):
        if line_no % 8192 == 0:
            ctx.check_cancelled()
        stripped = raw_line.strip()
        if not stripped:
            continue
        # Стёртая flash: свёрнутая (.fill) или построчно в старом листинге.
        if stripped.startswith(".fill ") and ": erased flash" in stripped:
            ctx.skipped_ff_insns += int(stripped.split()[1].rstrip(",")) // 2
        if not pending_labels and stripped.startswith(".byte 0xff, 0xff  ; 0x"):
            ctx.skipped_ff_insns += 1
            continue
        m_sec = _SECTION_RE.match(raw_line)
        if m_sec:
            cur_section = m_sec.group(1)
            continue
        m_lbl = _LABEL_RE.match(raw_line)
        if m_lbl:
            lbl = m_lbl.group(1)
            pending_labels.append(lbl)
            is_top_fn = (
                lbl in known_fn_names
                or lbl.startswith(("sub_", "ISR_", "__vector_"))
                or lbl in ("reset_handler", "__bad_interrupt", "main", "setup", "loop")
            )
            if is_top_fn:
                cur_fn_name = lbl
                cur_fn_addr = known_fn_names.get(lbl, "")
            continue
        if stripped.startswith(";"):
            continue

        code_part, _, comment_part = raw_line.partition(";")
        m_addr = _ADDR_RE.search(";" + comment_part) if comment_part else None
        if not m_addr:
            continue
        addr_int = int(m_addr.group(1), 16)
        _, addr_hex = normalize_address(addr_int)

        if pending_labels:
            for pl in pending_labels:
                ctx.label_to_addr[pl] = addr_hex
                if pl == cur_fn_name and not cur_fn_addr:
                    cur_fn_addr = addr_hex
                    ctx.func_name_by_addr[addr_hex] = pl
            pending_labels.clear()
        if cur_fn_addr and cur_fn_addr not in ctx.func_name_by_addr and cur_fn_name:
            ctx.func_name_by_addr[cur_fn_addr] = cur_fn_name

        m_raw = _RAW_BYTE_RE.match(code_part)
        if m_raw:
            payload = m_raw.group(1).strip()
            if _ALL_FF_RE.match(payload):
                ctx.skipped_ff_insns += 1
                continue
            ins = ParsedInsn(
                line_no=line_no, addr=addr_int, addr_hex=addr_hex,
                mnemonic=".byte", ops_raw=payload, operands=(payload,),
                comment=comment_part.strip(), func_name=cur_fn_name,
                func_addr_hex=cur_fn_addr, section=cur_section, is_raw=True,
            )
            ctx.instructions.append(ins)
            ctx.addr_to_insn.setdefault(addr_int, ins)
            continue

        m_ins = _INSN_RE.match(code_part)
        if not m_ins:
            continue
        mnem = m_ins.group(1).lower()
        ops_raw = (m_ins.group(2) or "").strip()
        ops = tuple(p.strip() for p in ops_raw.split(",") if p.strip()) if ops_raw else ()
        # Пропуск стираных слов Flash, декодированных как `0xffff` / `nop` в самом конце raw
        ins = ParsedInsn(
            line_no=line_no, addr=addr_int, addr_hex=addr_hex,
            mnemonic=mnem, ops_raw=ops_raw, operands=ops,
            comment=comment_part.strip(), func_name=cur_fn_name,
            func_addr_hex=cur_fn_addr, section=cur_section, is_raw=False,
        )
        ctx.instructions.append(ins)
        ctx.addr_to_insn[addr_int] = ins
        ctx.code_addrs.add(addr_int)
        if cur_fn_addr:
            ctx.func_insns[cur_fn_addr].append(ins)


class AnalysisPass:
    name: str = "base"

    def run(self, ctx: AnalysisContext) -> None:
        raise NotImplementedError


class HardwareSfrPass(AnalysisPass):
    """Проход 1: расшифровка обращений к регистрам SFR/MMIO, битам и пинам Arduino."""

    name = "hardware_sfr"

    def run(self, ctx: AnalysisContext) -> None:
        if ctx.architecture != "avr":
            if ctx.device_desc is not None:
                _annotate_svd_mmio(ctx)
            return
        hw = ctx.hw_defs
        for idx, ins in enumerate(ctx.instructions):
            if idx % 4096 == 0:
                ctx.check_cancelled()
            if ins.is_raw:
                continue
            m = ins.mnemonic
            ops = ins.operands

            reg_info: Optional[RegisterInfo] = None
            op_kind = ""
            bit_idx: Optional[int] = None
            src_or_dst_reg = ""

            if m == "in" and len(ops) == 2:
                io_a = _parse_int(ops[1])
                if io_a is not None:
                    reg_info = hw.lookup_io(io_a)
                    op_kind = "read"
                    src_or_dst_reg = ops[0]
            elif m == "out" and len(ops) == 2:
                io_a = _parse_int(ops[0])
                if io_a is not None:
                    reg_info = hw.lookup_io(io_a)
                    op_kind = "write"
                    src_or_dst_reg = ops[1]
            elif m in ("sbi", "cbi") and len(ops) == 2:
                io_a = _parse_int(ops[0])
                b = _parse_int(ops[1])
                if io_a is not None and b is not None:
                    reg_info = hw.lookup_io(io_a)
                    op_kind = "set_bit" if m == "sbi" else "clr_bit"
                    bit_idx = b
            elif m in ("sbis", "sbic") and len(ops) == 2:
                io_a = _parse_int(ops[0])
                b = _parse_int(ops[1])
                if io_a is not None and b is not None:
                    reg_info = hw.lookup_io(io_a)
                    op_kind = "skip_set" if m == "sbis" else "skip_clr"
                    bit_idx = b
            elif m == "lds" and len(ops) == 2:
                ma = _parse_int(ops[1])
                if ma is not None:
                    reg_info = hw.lookup_mem(ma)
                    op_kind = "read"
                    src_or_dst_reg = ops[0]
            elif m == "sts" and len(ops) == 2:
                ma = _parse_int(ops[0])
                if ma is not None:
                    reg_info = hw.lookup_mem(ma)
                    op_kind = "write"
                    src_or_dst_reg = ops[1]

            if reg_info is None:
                continue

            ctx.sfr_hits += 1
            if reg_info.peripheral == "wdt" and op_kind in ("write", "set_bit"):
                ctx.wdt_used_anywhere = True

            if ins.func_addr_hex and reg_info.peripheral and reg_info.peripheral != "cpu":
                ctx.func_peripherals[ins.func_addr_hex][reg_info.peripheral] += 1
            if ins.func_addr_hex:
                rw = "w" if op_kind in ("write", "set_bit", "clr_bit") else "r"
                ctx.func_reg_ops[ins.func_addr_hex][reg_info.name].add(rw)

            verb: CommentVerbosity = "verbose" if reg_info.verbose_only else "compact"
            if op_kind == "set_bit" and bit_idx is not None:
                bl = hw.bit_label(reg_info, bit_idx)
                extra = " — выход" if reg_info.port_kind == "DDR" else (" — HIGH" if reg_info.port_kind == "PORT" else (" — перекл." if reg_info.port_kind == "PIN" else ""))
                text = f"{reg_info.name} |= (1<<{bit_idx}) [{bl}]{extra}"
            elif op_kind == "clr_bit" and bit_idx is not None:
                bl = hw.bit_label(reg_info, bit_idx)
                extra = " — вход" if reg_info.port_kind == "DDR" else (" — LOW" if reg_info.port_kind == "PORT" else "")
                text = f"{reg_info.name} &= ~(1<<{bit_idx}) [{bl}]{extra}"
            elif op_kind == "skip_set" and bit_idx is not None:
                bl = hw.bit_label(reg_info, bit_idx)
                text = f"пропуск, если {reg_info.name}.{bit_idx} [{bl}] == 1"
            elif op_kind == "skip_clr" and bit_idx is not None:
                bl = hw.bit_label(reg_info, bit_idx)
                text = f"пропуск, если {reg_info.name}.{bit_idx} [{bl}] == 0"
            elif op_kind == "write":
                text = f"{reg_info.name} = {src_or_dst_reg}" + (f" ({reg_info.desc})" if reg_info.desc else "")
            else:
                text = f"{src_or_dst_reg} = {reg_info.name}" + (f" ({reg_info.desc})" if reg_info.desc else "")

            ctx.add_comment(ins.addr_hex, text, kind="eol", verbosity=verb)


class XrefsAndSymbolsPass(AnalysisPass):
    """Проход 2: перекрёстные ссылки (call/jump/read/write) и автоименование SRAM-переменных."""

    name = "xrefs_and_symbols"

    def run(self, ctx: AnalysisContext) -> None:
        hw = ctx.hw_defs
        for idx, ins in enumerate(ctx.instructions):
            if idx % 4096 == 0:
                ctx.check_cancelled()
            if ins.is_raw:
                continue
            m = ins.mnemonic
            ops = ins.operands
            fn_label = ins.func_name or ins.func_addr_hex or "global"
            is_isr = ins.func_name.startswith(("ISR_", "__vector_"))

            # Переходы и вызовы
            if m in _CALL_MNEMS and ops:
                target_tok = ops[-1]
                t_hex = ctx.label_to_addr.get(target_tok)
                if not t_hex:
                    ti = _parse_int(target_tok)
                    if ti is not None:
                        _, t_hex = normalize_address(ti)
                if t_hex:
                    ctx.add_xref(t_hex, ins.addr_hex, "call", fn_label)
            elif _is_branch(m) and ops:
                target_tok = ops[-1]
                t_hex = ctx.label_to_addr.get(target_tok)
                if t_hex and not target_tok.startswith("loc_"):
                    ctx.add_xref(t_hex, ins.addr_hex, "jump", fn_label)

            # Обращения к SRAM (AVR lds/sts)
            if ctx.architecture == "avr" and m in ("lds", "sts") and len(ops) == 2:
                addr_tok = ops[1] if m == "lds" else ops[0]
                ma = _parse_int(addr_tok)
                if ma is None or hw.lookup_mem(ma) is not None or not hw.is_sram(ma):
                    continue
                st = ctx.get_sram(ma)
                kind = "read" if m == "lds" else "write"
                ctx.add_xref(st.addr_hex, ins.addr_hex, kind, fn_label)
                if kind == "read":
                    st.read_count += 1
                    st.readers.add(fn_label)
                    if is_isr:
                        st.isr_readers.add(fn_label)
                else:
                    st.write_count += 1
                    st.writers.add(fn_label)
                    if is_isr:
                        st.isr_writers.add(fn_label)

        # Определение 16-битных пар (addr и addr+1 читаются/пишутся подряд)
        if ctx.architecture == "avr":
            for i in range(len(ctx.instructions) - 1):
                a, b = ctx.instructions[i], ctx.instructions[i + 1]
                if a.func_addr_hex != b.func_addr_hex or a.mnemonic != b.mnemonic:
                    continue
                if a.mnemonic not in ("lds", "sts") or len(a.operands) != 2 or len(b.operands) != 2:
                    continue
                aa = _parse_int(a.operands[1] if a.mnemonic == "lds" else a.operands[0])
                ba = _parse_int(b.operands[1] if b.mnemonic == "lds" else b.operands[0])
                if aa is None or ba is None:
                    continue
                if aa in ctx.sram and ba in ctx.sram:
                    ra = _reg_num(a.operands[0] if a.mnemonic == "lds" else a.operands[1])
                    rb = _reg_num(b.operands[0] if b.mnemonic == "lds" else b.operands[1])
                    if ra is not None and rb is not None:
                        if ba == aa + 1 and rb == ra + 1:
                            ctx.sram[aa].width_bytes = max(ctx.sram[aa].width_bytes, 2)
                            ctx.sram[ba].part_of_addr = aa
                        elif ba == aa - 1 and rb == ra - 1:
                            ctx.sram[ba].width_bytes = max(ctx.sram[ba].width_bytes, 2)
                            ctx.sram[aa].part_of_addr = ba

        # Формирование имён и типов для обнаруженных SRAM-переменных
        used_names: Set[str] = {
            s.layers[l].value
            for s in ctx.db.symbols.values()
            for l in ("user", "imported", "ai")
            if l in s.layers
        }
        for addr in sorted(ctx.sram):
            st = ctx.sram[addr]
            if st.part_of_addr is not None:
                continue
            hex_suffix = f"{addr:04x}"
            base_type = "uint16_t" if st.width_bytes >= 2 else "uint8_t"
            var_type = f"volatile {base_type}" if st.is_isr_shared else base_type

            all_isr = st.isr_writers | st.isr_readers
            if st.is_isr_shared and any("TIMER" in nm.upper() for nm in st.isr_writers):
                prefix = "g_timer_ticks" if st.width_bytes >= 2 else "g_timer_flag"
            elif st.is_isr_shared and any("USART" in nm.upper() or "UART" in nm.upper() for nm in all_isr):
                prefix = "g_uart_isr"
            elif st.is_isr_shared:
                prefix = "g_isr_shared"
            elif all_isr:
                prefix = "g_isr_var"
            elif st.write_count == 1 and st.read_count >= 1:
                prefix = "g_state"
            elif st.write_count > 1 and st.read_count > 1:
                prefix = "g_var"
            elif st.write_count == 0 and st.read_count > 0:
                prefix = "g_ro_data"
            else:
                prefix = "g_sram"

            cand = f"{prefix}_{hex_suffix}"
            n = 2
            while cand in used_names:
                cand = f"{prefix}_{hex_suffix}_{n}"
                n += 1
            used_names.add(cand)
            rationale = f"SRAM R={st.read_count} W={st.write_count}" + (" (разделяется с ISR)" if st.is_isr_shared else "")
            ctx.pending_symbols[addr] = (cand, var_type, rationale)

        # Короткий verbose-комментарий на инструкциях доступа к SRAM (в compact имя видно через overlay/подмену)
        for ins in ctx.instructions:
            if ctx.architecture != "avr" or ins.is_raw or ins.mnemonic not in ("lds", "sts") or len(ins.operands) != 2:
                continue
            addr_tok = ins.operands[1] if ins.mnemonic == "lds" else ins.operands[0]
            ma = _parse_int(addr_tok)
            if ma is None or ma not in ctx.sram:
                continue
            st = ctx.sram[ma]
            base_a = st.part_of_addr if st.part_of_addr is not None else ma
            sym_info = ctx.pending_symbols.get(base_a)
            if not sym_info:
                continue
            sname, vtype, _ = sym_info
            tag = f"{sname} [hi]" if st.part_of_addr is not None else sname
            if ins.mnemonic == "sts":
                ctx.add_comment(ins.addr_hex, f"{tag} = {ins.operands[1]} ({vtype})", kind="eol", verbosity="verbose")
            else:
                ctx.add_comment(ins.addr_hex, f"{ins.operands[0]} = {tag} ({vtype})", kind="eol", verbosity="verbose")


class IdiomsAndStringsPass(AnalysisPass):
    """Проход 3: AVR-идиомы (критические секции, прерывания, стек) и ссылки на строки."""

    name = "idioms_and_strings"

    def run(self, ctx: AnalysisContext) -> None:
        # Индексируем строки из BinaryInspector
        if ctx.inspector is not None:
            try:
                for es in ctx.inspector.extract_strings(min_len=4, include_utf16le=False, max_strings=2000):
                    preview = es.text.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
                    if len(preview) > 48:
                        preview = preview[:45] + "..."
                    ctx.string_by_addr[int(es.address)] = preview
            except Exception:
                pass

        insns = ctx.instructions
        sreg_saved_reg: Optional[str] = None
        in_crit_fn = ""
        crit_start_idx = -1

        # Состояние последних `ldi rX, imm` внутри текущей функции (для поиска 16-бит адресов строк)
        last_ldi: Dict[int, int] = {}
        last_fn = ""

        for i, ins in enumerate(insns):
            if i % 4096 == 0:
                ctx.check_cancelled()
            if ins.func_addr_hex != last_fn:
                last_fn = ins.func_addr_hex
                last_ldi.clear()
                sreg_saved_reg = None
                in_crit_fn = ""
                crit_start_idx = -1

            if ins.is_raw:
                continue
            m = ins.mnemonic
            ops = ins.operands

            if ctx.architecture == "avr":
                if m == "cli":
                    if ins.func_addr_hex:
                        ctx.func_has_cli.add(ins.func_addr_hex)
                    ctx.add_comment(ins.addr_hex, "запретить глобальные прерывания (CLI)", kind="eol", verbosity="compact")
                    if sreg_saved_reg and i - crit_start_idx <= 2:
                        ctx.add_comment(ins.addr_hex, "начало критической секции (SREG сохранён)", kind="pre", verbosity="compact")
                        in_crit_fn = ins.func_addr_hex
                elif m == "sei":
                    if ins.func_addr_hex:
                        ctx.func_has_sei_addrs[ins.func_addr_hex].append(ins.addr_hex)
                    ctx.add_comment(ins.addr_hex, "разрешить глобальные прерывания (SEI)", kind="eol", verbosity="compact")
                elif m == "wdr":
                    ctx.wdt_used_anywhere = True
                    ctx.add_comment(ins.addr_hex, "сброс сторожевого таймера (Watchdog)", kind="eol", verbosity="compact")
                elif m == "sleep":
                    ctx.add_comment(ins.addr_hex, "переход CPU в режим сна", kind="eol", verbosity="compact")
                elif m == "reti":
                    ctx.add_comment(ins.addr_hex, "возврат из прерывания (восст. I-флаг)", kind="eol", verbosity="compact")
                elif m == "eor" and len(ops) == 2 and ops[0].lower() == "r1" and ops[1].lower() == "r1":
                    ctx.add_comment(ins.addr_hex, "__zero_reg__ = 0 (соглашение AVR-GCC)", kind="eol", verbosity="verbose")
                elif m in ("lpm", "elpm"):
                    ctx.add_comment(ins.addr_hex, "чтение байта из Flash по указателю Z", kind="eol", verbosity="verbose")
                elif m in ("in", "out") and len(ops) == 2:
                    io_a = _parse_int(ops[1] if m == "in" else ops[0])
                    if io_a == 0x3F:  # SREG
                        if m == "in":
                            sreg_saved_reg = ops[0].lower()
                            crit_start_idx = i
                        elif m == "out" and sreg_saved_reg and ops[1].lower() == sreg_saved_reg and in_crit_fn == ins.func_addr_hex:
                            ctx.add_comment(ins.addr_hex, "конец критической секции (восст. SREG)", kind="eol", verbosity="compact")
                            for j in range(crit_start_idx, i + 1):
                                ctx.crit_section_addrs.add(insns[j].addr_hex)
                            sreg_saved_reg = None
                            in_crit_fn = ""

                # Отслеживание `ldi rX, lo` + `ldi r(X+1), hi` для ссылок на строки во Flash
                if m == "ldi" and len(ops) == 2:
                    rn = _reg_num(ops[0])
                    iv = _parse_int(ops[1])
                    if rn is not None and iv is not None:
                        last_ldi[rn] = iv & 0xFF
                        if ctx.string_by_addr and rn in (17, 19, 21, 23, 25, 27, 29, 31) and (rn - 1) in last_ldi:
                            pair_addr = (last_ldi[rn] << 8) | last_ldi[rn - 1]
                            if pair_addr in ctx.string_by_addr:
                                s_prev = ctx.string_by_addr[pair_addr]
                                ctx.add_comment(ins.addr_hex, f'указатель 0x{pair_addr:04X} -> "{s_prev}"', kind="eol", verbosity="compact")
                                ctx.strings_linked += 1
                                if ins.func_addr_hex and s_prev not in ctx.func_strings[ins.func_addr_hex]:
                                    ctx.func_strings[ins.func_addr_hex].append(s_prev)
                                ctx.add_xref(f"0x{pair_addr:04X}", ins.addr_hex, "data", ins.func_name or ins.func_addr_hex)
                elif m in ("call", "rcall", "ret", "reti", "jmp", "rjmp"):
                    last_ldi.clear()
                elif m in ("mov", "ld", "lds", "in", "pop", "add", "sub", "adiw", "sbiw", "clr", "eor") and ops:
                    rn = _reg_num(ops[0])
                    if rn is not None:
                        last_ldi.pop(rn, None)


def _nearest_std_baud(baud: float) -> Optional[int]:
    for sb in _STD_BAUDS:
        if abs(baud - sb) / sb <= 0.035:
            return sb
    return None


class FunctionsAndFindingsPass(AnalysisPass):
    """Проход 4: CRT, оценка UART/задержек, именование функций, сводки и поиск багов."""

    name = "functions_and_findings"

    def run(self, ctx: AnalysisContext) -> None:
        used_names: Set[str] = set()
        for fn in ctx.db.functions.values():
            used_names.add(fn.original_name)
            rn = ctx.db.resolve_function_name(fn.address_hex, hidden_layers=("auto",))
            used_names.add(rn["name"])

        for fn_addr, insns in sorted(ctx.func_insns.items()):
            ctx.check_cancelled()
            orig_name = ctx.func_name_by_addr.get(fn_addr, f"sub_{fn_addr[2:].lower()}")
            fn_rec = ctx.db.functions.get(fn_addr)
            if fn_rec is not None:
                orig_name = fn_rec.original_name

            tags: List[str] = []
            if orig_name.startswith(("ISR_", "__vector_")):
                tags.append("isr")
            if orig_name == "reset_handler":
                tags.append("entry")

            callees_cnt = sum(1 for x in insns if x.mnemonic in _CALL_MNEMS)
            if callees_cnt == 0 and len(insns) > 0:
                tags.append("leaf")

            # Простая оценка стекового фрейма (push в начале)
            push_cnt = 0
            for ins in insns[:16]:
                if ins.mnemonic == "push":
                    push_cnt += 1
                elif push_cnt > 0:
                    break
            if push_cnt >= 2:
                ctx.add_comment(insns[0].addr_hex, f"пролог: сохранено {push_cnt} рег. в стеке", kind="pre", verbosity="verbose")

            # 1) Проверка скорости UART (UBRR0L/UBRR0H) — приоритет у Data-Flow
            detected_baud: Optional[Tuple[int, int]] = None  # (uart_idx, baud)
            detected_delay_ms: Optional[float] = None
            if ctx.architecture == "avr":
                detected_baud = ctx.func_df_baud.get(fn_addr) or self._detect_uart_baud(ctx, insns)
                detected_delay_ms = ctx.func_df_delay_ms.get(fn_addr)
                if detected_delay_ms is None:
                    detected_delay_ms = self._detect_sbiw_delay(ctx, insns)

            # 2) Автоименование `sub_*`
            suggested: Optional[Tuple[str, str]] = None
            if orig_name.startswith("sub_"):
                suggested = self._suggest_function_name(ctx, fn_addr, insns, detected_baud, detected_delay_ms)
                if suggested is not None:
                    base_nm, rationale = suggested
                    if is_valid_identifier(base_nm):
                        cand = base_nm
                        suffix = 2
                        while cand in used_names:
                            cand = f"{base_nm}_{suffix}"
                            suffix += 1
                        used_names.add(cand)
                        ctx.pending_func_names[fn_addr] = (cand, rationale)

            # 3) Теги и сводка функции
            periph_counts = ctx.func_peripherals.get(fn_addr)
            top_periph = [p for p, _ in periph_counts.most_common(4)] if periph_counts else []
            for tp in top_periph:
                if tp not in tags:
                    tags.append(tp)

            in_xrefs = ctx.xrefs.get(fn_addr, [])
            summary_parts = [f"инструкций: {len(insns)}"]
            if in_xrefs:
                callers = sorted({x["from_func"] for x in in_xrefs})[:5]
                more = f" (+{len(in_xrefs) - len(callers)})" if len(in_xrefs) > len(callers) else ""
                summary_parts.append(f"XREFS ({len(in_xrefs)}): {', '.join(callers)}{more}")
            if top_periph:
                summary_parts.append(f"периферия: {', '.join(top_periph)}")
            if detected_baud:
                summary_parts.append(f"UART{detected_baud[0]} ≈ {detected_baud[1]} бод")
            if detected_delay_ms is not None:
                summary_parts.append(f"задержка ≈ {detected_delay_ms:.2f} мс" if detected_delay_ms >= 1.0 else f"задержка ≈ {detected_delay_ms * 1000:.0f} мкс")
            f_strs = ctx.func_strings.get(fn_addr, [])
            if f_strs:
                summary_parts.append("строки: " + ", ".join(f'"{s[:24]}"' for s in f_strs[:3]))

            ctx.pending_func_summaries[fn_addr] = (" | ".join(summary_parts), tags)

            # 4) Находки безопасности / аппаратных багов
            if orig_name.startswith(("ISR_", "__vector_")):
                for sei_addr in ctx.func_has_sei_addrs.get(fn_addr, []):
                    ctx.pending_findings.append((
                        sei_addr,
                        "MEDIUM",
                        "isr_nesting",
                        f"Инструкция SEI внутри {orig_name} разрешает вложенные прерывания (риск переполнения стека).",
                    ))

        # Неатомарный доступ к многобайтовым SRAM-переменным, разделяемым с ISR
        for addr, st in sorted(ctx.sram.items()):
            if st.part_of_addr is not None or st.width_bytes < 2 or not st.is_isr_shared:
                continue
            main_users = (st.readers - st.isr_readers) | (st.writers - st.isr_writers)
            unprotected = []
            for fn_nm in sorted(main_users):
                fa = ctx.label_to_addr.get(fn_nm, "")
                if fa and fa not in ctx.func_has_cli:
                    unprotected.append(fn_nm)
            if unprotected:
                sname = ctx.pending_symbols.get(addr, (st.addr_hex, "", ""))[0]
                ctx.pending_findings.append((
                    st.addr_hex,
                    "HIGH",
                    "isr_race",
                    f"16-битная переменная {sname} ({st.addr_hex}) разделяется с ISR, но в {', '.join(unprotected[:4])} не обнаружен CLI/критическая секция (возможен разрыв чтения/записи).",
                ))

    def _detect_uart_baud(self, ctx: AnalysisContext, insns: List[ParsedInsn]) -> Optional[Tuple[int, int]]:
        reg_vals: Dict[int, int] = {}
        ubrr_l: Dict[int, Tuple[int, str]] = {}
        ubrr_h: Dict[int, int] = {}
        u2x: Dict[int, bool] = {}
        for ins in insns:
            m, ops = ins.mnemonic, ins.operands
            if m == "ldi" and len(ops) == 2:
                rn, iv = _reg_num(ops[0]), _parse_int(ops[1])
                if rn is not None and iv is not None:
                    reg_vals[rn] = iv & 0xFF
            elif m == "sts" and len(ops) == 2:
                ma = _parse_int(ops[0])
                rn = _reg_num(ops[1])
                ri = ctx.hw_defs.lookup_mem(ma) if ma is not None else None
                if ri is None or rn is None:
                    continue
                val = 0 if rn == 1 else reg_vals.get(rn)
                if val is None:
                    continue
                ml = re.fullmatch(r"UBRR(\d)L", ri.name)
                mh = re.fullmatch(r"UBRR(\d)H", ri.name)
                ma_reg = re.fullmatch(r"UCSR(\d)A", ri.name)
                if ml:
                    ubrr_l[int(ml.group(1))] = (val, ins.addr_hex)
                elif mh:
                    ubrr_h[int(mh.group(1))] = val
                elif ma_reg:
                    u2x[int(ma_reg.group(1))] = bool(val & 0x02)
            elif m in ("call", "rcall"):
                reg_vals.clear()

        for uidx, (lo, ah) in ubrr_l.items():
            hi = ubrr_h.get(uidx, 0)
            ubrr = (hi << 8) | lo
            div = 8 if u2x.get(uidx, False) else 16
            baud = ctx.f_cpu / (div * (ubrr + 1))
            std = _nearest_std_baud(baud)
            shown = std if std is not None else int(round(baud))
            if 150 <= shown <= 2_000_000:
                ctx.add_comment(
                    ah,
                    f"UART{uidx} UBRR={ubrr} ({'U2X' if div == 8 else '1x'}) ≈ {shown} бод @ {ctx.f_cpu // 1_000_000} MHz",
                    kind="eol",
                    verbosity="compact",
                )
                return uidx, shown
        return None

    def _detect_sbiw_delay(self, ctx: AnalysisContext, insns: List[ParsedInsn]) -> Optional[float]:
        # Короткая функция вида `ldi r24, lo; ldi r25, hi; sbiw r24, 1; brne .-4` (4 такта/итерация)
        if len(insns) > 20 or ctx.f_cpu <= 0:
            return None
        ldi_vals: Dict[int, int] = {}
        for i, ins in enumerate(insns):
            if ins.mnemonic == "ldi" and len(ins.operands) == 2:
                rn, iv = _reg_num(ins.operands[0]), _parse_int(ins.operands[1])
                if rn is not None and iv is not None:
                    ldi_vals[rn] = iv & 0xFF
            elif ins.mnemonic == "sbiw" and len(ins.operands) == 2 and i + 1 < len(insns):
                rn = _reg_num(ins.operands[0])
                step = _parse_int(ins.operands[1])
                nxt = insns[i + 1]
                if rn in (24, 26, 28, 30) and step == 1 and nxt.mnemonic == "brne":
                    if rn in ldi_vals and (rn + 1) in ldi_vals:
                        cnt = (ldi_vals[rn + 1] << 8) | ldi_vals[rn]
                        if cnt >= 10:
                            ms = (cnt * 4.0) / ctx.f_cpu * 1000.0
                            ctx.add_comment(
                                ins.addr_hex,
                                f"цикл задержки: {cnt} итер. ≈ {ms:.2f} мс" if ms >= 1.0 else f"цикл задержки: {cnt} итер. ≈ {ms * 1000:.0f} мкс",
                                kind="eol",
                                verbosity="compact",
                            )
                            return ms
        return None

    def _suggest_function_name(
        self,
        ctx: AnalysisContext,
        fn_addr: str,
        insns: List[ParsedInsn],
        detected_baud: Optional[Tuple[int, int]],
        detected_delay_ms: Optional[float],
    ) -> Optional[Tuple[str, str]]:
        # CRT-шаблоны
        mnems = [x.mnemonic for x in insns]
        if 4 <= len(insns) <= 14 and "st" in mnems and "cpi" in mnems and "lpm" not in mnems:
            if any("r1" in x.operands for x in insns if x.mnemonic == "st"):
                return "__do_clear_bss", "CRT: обнуление секции .bss"
        if 6 <= len(insns) <= 20 and ("lpm" in mnems or "elpm" in mnems) and "st" in mnems and "cpi" in mnems:
            return "__do_copy_data", "CRT: копирование .data из Flash в SRAM"

        if detected_baud is not None:
            return f"uart{detected_baud[0]}_init_{detected_baud[1]}", f"настройка UBRR{detected_baud[0]} на {detected_baud[1]} бод"

        if detected_delay_ms is not None and len(insns) <= 12:
            if detected_delay_ms >= 1.0:
                return f"delay_approx_{int(round(detected_delay_ms))}ms", "цикл задержки sbiw+brne"
            return "delay_loop_us", "короткий цикл задержки sbiw+brne"

        reg_ops = ctx.func_reg_ops.get(fn_addr, {})
        for uidx in range(4):
            udr = reg_ops.get(f"UDR{uidx}", set())
            if "w" in udr and "r" not in udr:
                return f"uart{uidx}_putc", f"запись в UDR{uidx}"
            if "r" in udr and "w" not in udr:
                return f"uart{uidx}_getc", f"чтение из UDR{uidx}"

        if "ADCSRA" in reg_ops and ("ADCL" in reg_ops or "ADCH" in reg_ops):
            return "adc_read", "работа с ADCSRA и чтение ADCL/ADCH"
        if "ADCSRA" in reg_ops and "ADMUX" in reg_ops:
            return "adc_init", "настройка ADMUX/ADCSRA"
        if "SPDR" in reg_ops and "r" in reg_ops["SPDR"] and "w" in reg_ops["SPDR"]:
            return "spi_transfer", "обмен через SPDR"
        if "SPCR" in reg_ops and "w" in reg_ops["SPCR"]:
            return "spi_init", "настройка SPCR"
        if "TWCR" in reg_ops:
            return "i2c_transfer", "работа с TWCR (I2C/TWI)"
        if "EECR" in reg_ops:
            return "eeprom_access", "работа с регистрами EEPROM"
        if "WDTCSR" in reg_ops or "WDTCR" in reg_ops:
            return "wdt_config", "настройка сторожевого таймера"

        periph = ctx.func_peripherals.get(fn_addr)
        if periph:
            dom, cnt = periph.most_common(1)[0]
            if cnt >= 2:
                if dom.startswith("timer"):
                    return f"{dom}_config", f"основная периферия: {dom}"
                if dom.startswith("gpio_"):
                    port_l = dom.split("_", 1)[1]
                    return f"gpio_port{port_l}_update", f"работа с портом P{port_l.upper()}"
        return None


class SignatureMatchPass(AnalysisPass):
    """Проход 6: сопоставление функций со встроенными и пользовательскими сигнатурами."""

    name = "signatures"

    def run(self, ctx: AnalysisContext) -> None:
        from core.analysis.signatures import run_signature_pass

        run_signature_pass(ctx)


_MMIO_HEX_RE = re.compile(r"\b(?:0x([0-9a-fA-F]{6,8})|([0-9a-fA-F]{8}))\b")


def _annotate_svd_mmio(ctx: AnalysisContext) -> None:
    """Аннотирует обращения к 32-битным MMIO-регистрам по загруженному SVD (ARM/RISC-V)."""
    desc = ctx.device_desc
    if desc is None or not getattr(desc, "registers", None):
        return
    for idx, ins in enumerate(ctx.instructions):
        if idx % 4096 == 0:
            ctx.check_cancelled()
        if ins.is_raw:
            continue
        blob = f"{ins.ops_raw} {ins.comment}"
        seen_here: Set[int] = set()
        for m in _MMIO_HEX_RE.finditer(blob):
            hex_s = m.group(1) or m.group(2)
            addr = int(hex_s, 16)
            if addr == ins.addr or addr in seen_here:
                continue
            rdesc = desc.lookup_address(addr)
            if rdesc is None:
                continue
            seen_here.add(addr)
            note = f"MMIO: {rdesc.full_name} (0x{addr:08X})"
            if rdesc.description:
                note += f" — {rdesc.description[:80]}"
            ctx.add_comment(ins.addr_hex, note, kind="eol", verbosity="compact")
            ctx.sfr_hits += 1
            if ins.func_addr_hex and rdesc.peripheral:
                ctx.func_peripherals[ins.func_addr_hex][rdesc.peripheral.lower()] += 1


def default_passes() -> List[AnalysisPass]:
    from core.analysis.deep_passes import DataFlowAndAbiPass, StructuresAndTablesPass

    return [
        HardwareSfrPass(),
        XrefsAndSymbolsPass(),
        IdiomsAndStringsPass(),
        DataFlowAndAbiPass(),
        FunctionsAndFindingsPass(),
        SignatureMatchPass(),
        StructuresAndTablesPass(),
    ]


class StaticAnalysisPipeline:
    """Оркестратор проходов статического анализа. Всегда запускается явно по команде."""

    def __init__(self, passes: Optional[Iterable[AnalysisPass]] = None):
        self.passes: List[AnalysisPass] = list(passes) if passes is not None else default_passes()

    def run(
        self,
        raw_asm: str,
        db: AnalysisDB,
        *,
        mcu_type: Optional[str] = None,
        board_id: Optional[str] = None,
        f_cpu: Optional[int] = None,
        toolchain_bin_dir: Optional[str] = None,
        inspector: Optional[BinaryInspector] = None,
        device_desc: Optional[Any] = None,
        signature_db: Optional[Any] = None,
        clear_previous_auto: bool = True,
        cancel_check: Optional[Callable[[], bool]] = None,
        progress_cb: Optional[Callable[[str], None]] = None,
    ) -> StaticAnalysisReport:
        t0 = time.monotonic()
        mcu = (mcu_type or db.mcu_type or "atmega328p").lower()
        prof = get_mcu_profile(mcu) or {}
        arch = str(prof.get("architecture") or db.architecture or "avr").lower()
        freq = int(f_cpu or prof.get("f_cpu") or 16_000_000)

        hw_defs = get_hardware_defs(mcu, board_id=board_id, toolchain_bin_dir=toolchain_bin_dir) if arch == "avr" else HardwareDefs(mcu_type=mcu, sram_start=0, sram_end=0, io_mem_offset=0)
        if device_desc is not None and arch == "avr" and hasattr(device_desc, "merge_into_hardware_defs"):
            hw_defs = device_desc.merge_into_hardware_defs(hw_defs)
        ctx = AnalysisContext(
            raw_asm=raw_asm or "",
            db=db,
            mcu_type=mcu,
            architecture=arch,
            f_cpu=freq,
            hw_defs=hw_defs,
            inspector=inspector,
            device_desc=device_desc,
            signature_db=signature_db,
            cancel_check=cancel_check,
            progress_cb=progress_cb,
        )
        report = StaticAnalysisReport(mcu_type=mcu, architecture=arch, f_cpu=freq)

        try:
            ctx.emit_progress("Автоанализ: разбор ASM-листинга...")
            _parse_asm_into_context(ctx)
            report.instructions_parsed = len(ctx.instructions)
            report.skipped_ff_insns = ctx.skipped_ff_insns

            for p in self.passes:
                ctx.check_cancelled()
                ctx.emit_progress(f"Автоанализ: проход {p.name}...")
                p.run(ctx)
                report.passes_run.append(p.name)

            ctx.check_cancelled()
            ctx.emit_progress("Автоанализ: запись результатов в AnalysisDB [auto]...")
            self._commit(ctx, report, clear_previous_auto=clear_previous_auto)
        except AnalysisCancelled:
            report.cancelled = True

        report.elapsed_s = round(time.monotonic() - t0, 3)
        return report

    def _commit(self, ctx: AnalysisContext, report: StaticAnalysisReport, *, clear_previous_auto: bool) -> None:
        db = ctx.db
        with db.transaction("Статический автоанализ (без AI)", layer="auto"):
            if clear_previous_auto:
                db.clear_layer("auto")

            # Гарантируем, что найденные в ASM функции зарегистрированы в db.functions
            for faddr, fname in ctx.func_name_by_addr.items():
                if faddr not in db.functions:
                    ai, ah = normalize_address(faddr)
                    db._mutate(
                        "functions",
                        ah,
                        FunctionRecord(
                            address=ai,
                            address_hex=ah,
                            original_name=fname,
                            is_entry=(fname == "reset_handler" or fname.startswith(("ISR_", "__vector_"))),
                        ),
                        f"Register function {fname}",
                        "auto",
                    )

            for faddr, (new_name, rationale) in ctx.pending_func_names.items():
                try:
                    db.set_function_name(
                        faddr, new_name, layer="auto", author="static_analyzer", rationale=rationale, confidence=0.75
                    )
                    report.functions_renamed += 1
                except ValueError:
                    pass

            for faddr, (summary, tags) in sorted(ctx.pending_func_summaries.items()):
                extra = ctx.func_extra_tags.get(faddr)
                merged_tags = list(dict.fromkeys([*tags, *(extra or [])]))
                proto = _format_func_prototype(ctx, db, faddr)
                try:
                    db.set_function_summary(
                        faddr, summary, prototype=proto, tags=merged_tags,
                        layer="auto", author="static_analyzer",
                    )
                    if proto:
                        report.prototypes_inferred += 1
                except ValueError:
                    pass

            for faddr in sorted(set(ctx.func_signatures.keys()) | set(ctx.func_sig_matches.keys())):
                if faddr in ctx.pending_func_summaries:
                    continue
                proto = _format_func_prototype(ctx, db, faddr)
                if not proto:
                    continue
                extra = list(dict.fromkeys(ctx.func_extra_tags.get(faddr, [])))
                try:
                    db.set_function_summary(
                        faddr, "", prototype=proto, tags=extra or None,
                        layer="auto", author="static_analyzer",
                    )
                    report.prototypes_inferred += 1
                except ValueError:
                    pass

            for tname, (tdef, trat) in sorted(ctx.pending_types.items()):
                try:
                    db.define_type(
                        tname, tdef, layer="auto",
                        author="static_analyzer", rationale=trat,
                    )
                except ValueError:
                    pass

            for saddr, (sname, vtype, rationale) in ctx.pending_symbols.items():
                _, ah = normalize_address(saddr)
                try:
                    db.set_variable_name(
                        ah, sname, kind="global", var_type=vtype, layer="auto", author="static_analyzer", rationale=rationale, confidence=0.7
                    )
                    report.symbols_added += 1
                except ValueError:
                    pass

            for (ah, kind), pc in ctx.comments.items():
                text = " | ".join(pc.parts) if kind == "eol" else "\n".join(pc.parts)
                try:
                    db.set_comment(ah, text, kind=kind, layer="auto", author="static_analyzer", verbosity=pc.verbosity)
                    report.comments_added += 1
                    if pc.verbosity == "compact":
                        report.comments_compact += 1
                    else:
                        report.comments_verbose += 1
                except ValueError:
                    pass

            for ah, sev, cat, desc in ctx.pending_findings:
                try:
                    db.add_finding(ah, sev, cat, desc, layer="auto")  # type: ignore[arg-type]
                    report.findings_added += 1
                except ValueError:
                    pass

        db.set_xrefs(dict(ctx.xrefs))
        report.sfr_hits = ctx.sfr_hits
        report.sfr_masks_decoded = ctx.sfr_masks_decoded
        report.strings_linked = ctx.strings_linked
        report.functions_total = len(ctx.func_insns)
        report.xrefs_targets = len(ctx.xrefs)
        report.xrefs_total = sum(len(v) for v in ctx.xrefs.values())
        report.switches_found = ctx.switches_found
        report.structs_found = ctx.structs_found
        report.progmem_tables_found = ctx.progmem_tables_found
        report.busy_waits_found = ctx.busy_waits_found
        report.signatures_matched = ctx.signatures_matched


def _format_func_prototype(ctx: AnalysisContext, db: AnalysisDB, faddr: str) -> str:
    """Форматирует C-прототип функции с её финальным именем после переименования."""
    hit = ctx.func_sig_matches.get(faddr)
    if hit is not None and getattr(hit.rule, "prototype", ""):
        prototype = str(hit.rule.prototype).strip()
        pending = ctx.pending_func_names.get(faddr)
        if pending and pending[0] != hit.rule.name:
            # Дубликат получил суффикс: прототип должен использовать то же имя.
            prototype = re.sub(
                rf"\b{re.escape(hit.rule.name)}(?=\s*\()", pending[0], prototype, count=1
            )
        return prototype
    sig = ctx.func_signatures.get(faddr)
    if sig is None:
        return ""
    orig = ctx.func_name_by_addr.get(faddr, "")
    pend = ctx.pending_func_names.get(faddr)
    if pend:
        eff = pend[0]
    else:
        rn = db.resolve_function_name(faddr)
        eff = str(rn.get("name") or orig) if isinstance(rn, dict) else (str(rn) if rn else orig)
    if not eff or eff == "reset_handler" or eff.startswith(
        ("ISR_", "__vector_", "__do_", "__ctors", "__dtors", "__bad_interrupt", "__tablejump")
    ):
        return ""
    if eff == "main":
        return "int main(void)"
    if len(sig.params) == 1:
        t0, n0, r0 = sig.params[0]
        el = eff.lower()
        if t0 == "uint8_t" and el.startswith("uart") and "putc" in el and n0 != "ch":
            sig.params[0] = (t0, "ch", r0)
        elif t0 == "uint8_t" and "spi_transfer" in el and n0 != "byte":
            sig.params[0] = (t0, "byte", r0)
        elif t0 == "uint16_t" and "delay" in el and n0 != "count":
            sig.params[0] = (t0, "count", r0)
    return sig.format_c(eff, static=False)
