"""
Внутрипроцедурный Data-Flow анализ (распространение констант и liveness)
и вывод сигнатур AVR-GCC ABI (Stage 6B, без Qt).

Используется проходами `DataFlowAndAbiPass` и `StructuresAndTablesPass`
для точного декодирования битовых масок SFR, вычисления `UBRR`/задержек,
определения прототипов `FunctionSignature`, таблиц `switch/case`, структур
и `PROGMEM`-массивов.
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

# Элементы решётки (lattice) для 8-битного регистра AVR:
#   UNDEF < 0..255 < TOP
UNDEF = -1
TOP = -2

_REG_RE = re.compile(r"^r([0-9]|[12][0-9]|3[01])$", re.IGNORECASE)
_NUM_RE = re.compile(r"^(?:0x([0-9a-fA-F]+)|0b([01]+)|([0-9]+))$")
_REL_RE = re.compile(r"^\.([+-])(?:0x([0-9a-fA-F]+)|([0-9]+))$")
_DISP_RE = re.compile(r"^([YZyz])\s*\+\s*(?:0x([0-9a-fA-F]+)|([0-9]+))$")
_PTR_RE = re.compile(r"^(-?)([XYZxyz])(\+?)$")

_CALL_MNEMS = frozenset({"call", "rcall", "icall", "eicall"})
_UNCOND_JUMP_MNEMS = frozenset({"jmp", "rjmp", "ijmp", "eijmp"})
_RET_MNEMS = frozenset({"ret", "reti"})
_SKIP_MNEMS = frozenset({"sbic", "sbis", "sbrc", "sbrs", "cpse"})
_COND_BRANCH_PREFIX = "br"

_PTR_TO_LO = {"x": 26, "y": 28, "z": 30}
_CALLER_SAVED = frozenset({0, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 30, 31})
_CALLEE_SAVED = frozenset({2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29})

# ABI-слоты аргументов AVR-GCC: от старшей пары к младшей
_ABI_SLOTS: Tuple[Tuple[int, int], ...] = ((24, 25), (22, 23), (20, 21), (18, 19), (16, 17))
_MAX_WORKLIST_INSNS = 4000


def parse_reg(token: str) -> Optional[int]:
    m = _REG_RE.match((token or "").strip())
    return int(m.group(1)) if m else None


def parse_imm(token: str) -> Optional[int]:
    t = (token or "").strip()
    m = _NUM_RE.match(t)
    if not m:
        return None
    if m.group(1) is not None:
        return int(m.group(1), 16)
    if m.group(2) is not None:
        return int(m.group(2), 2)
    return int(m.group(3), 10)


def parse_disp_operand(token: str) -> Optional[Tuple[int, int]]:
    """Разбирает `Y+k` / `Z+k` -> `(lo_reg, offset)`."""
    m = _DISP_RE.match((token or "").strip())
    if not m:
        return None
    lo = _PTR_TO_LO[m.group(1).lower()]
    off = int(m.group(2), 16) if m.group(2) is not None else int(m.group(3), 10)
    return lo, off


def parse_ptr_operand(token: str) -> Optional[Tuple[int, str]]:
    """Разбирает `X`, `Y+`, `-Z` -> `(lo_reg, mode)` где mode in ('', '+', '-')."""
    m = _PTR_RE.match((token or "").strip())
    if not m:
        return None
    if m.group(1) and m.group(3):
        return None
    lo = _PTR_TO_LO[m.group(2).lower()]
    mode = "-" if m.group(1) else ("+" if m.group(3) else "")
    return lo, mode


def is_cond_branch(mnem: str) -> bool:
    return mnem.startswith(_COND_BRANCH_PREFIX) and mnem != "break"


def resolve_branch_target(ins: Any, label_to_addr: Dict[str, int]) -> Optional[int]:
    """Возвращает байтовый адрес цели перехода/вызова или None."""
    if not ins.operands:
        return None
    op = ins.operands[0].strip()
    m_rel = _REL_RE.match(op)
    if m_rel:
        delta = int(m_rel.group(2), 16) if m_rel.group(2) is not None else int(m_rel.group(3), 10)
        if m_rel.group(1) == "-":
            delta = -delta
        return max(0, int(ins.addr) + 2 + delta)
    if op == ".":
        return int(ins.addr)
    iv = parse_imm(op)
    if iv is not None:
        return iv
    return label_to_addr.get(op)


def meet_val(a: int, b: int) -> int:
    if a == UNDEF:
        return b
    if b == UNDEF:
        return a
    if a == b:
        return a
    return TOP


def get_pair_const(regs: Sequence[int], lo: int) -> Optional[int]:
    if lo < 0 or lo + 1 >= len(regs):
        return None
    vl, vh = regs[lo], regs[lo + 1]
    if vl >= 0 and vh >= 0:
        return ((vh & 0xFF) << 8) | (vl & 0xFF)
    return None


@dataclass
class BasicBlock:
    block_id: int
    start: int  # включительно, индекс в insns
    end: int    # исключительно, индекс в insns
    succs: List[int] = field(default_factory=list)
    preds: List[int] = field(default_factory=list)


@dataclass
class FunctionSignature:
    return_type: str = "void"
    params: List[Tuple[str, str, Tuple[int, ...]]] = field(default_factory=list)  # (c_type, name, regs)
    confidence: str = "low"  # low | medium | high

    def format_c(self, func_name: str, *, static: bool = False) -> str:
        prefix = "static " if static and func_name != "main" else ""
        if func_name == "main":
            return "int main(void)"
        if not self.params:
            return f"{prefix}{self.return_type} {func_name}(void)"
        p_str = ", ".join(f"{t} {n}" for t, n, _ in self.params)
        return f"{prefix}{self.return_type} {func_name}({p_str})"


@dataclass
class FunctionDataFlow:
    func_addr: str
    blocks: List[BasicBlock]
    # Состояние 32 регистров ПЕРЕД каждой инструкцией (по индексу в insns)
    regs_before: List[Tuple[int, ...]]
    # Символьная база для указательной пары (lo_reg -> base_addr) при `base + idx`
    pair_base_before: List[Dict[int, int]]
    # Живые регистры ПОСЛЕ каждой инструкции (битовая маска 32 бит)
    live_after: List[int]
    # Живые регистры на входе в функцию (исключая пары push/pop callee-saved)
    live_in_entry: Set[int]
    # Регистры, сохранённые/восстановленные в прологе/эпилоге
    saved_regs: Set[int]
    # Выделенный стековый фрейм через Y (in r28, SPL; in r29, SPH; sbiw r28, K)
    has_frame_pointer: bool = False
    stack_frame_size: int = 0
    # Внутренняя эвристика: r24..r22 вычислены и не сброшены в I/O/память перед ret
    ret_candidate_regs: Set[int] = field(default_factory=set)
    # Использовался ли 4-байтный паттерн для r25:r22
    has_32bit_arg0: bool = False
    # Был ли применён упрощённый линейный режим
    simplified: bool = False


def avr_insn_rw(ins: Any) -> Tuple[Set[int], Set[int], Set[int]]:
    """
    Возвращает `(reads, writes, consumed_as_sink)` для AVR-инструкции.
    `consumed_as_sink` — регистры, переданные во внешний сток (`out`/`sts`/`st`/`std`),
    чтобы отличать scratch-регистры перед записью в SFR от возвращаемого значения.
    """
    m = ins.mnemonic
    ops = ins.operands
    reads: Set[int] = set()
    writes: Set[int] = set()
    sinks: Set[int] = set()

    if ins.is_raw:
        return reads, writes, sinks

    def _add_r(tok: str) -> Optional[int]:
        r = parse_reg(tok)
        if r is not None:
            reads.add(r)
        return r

    def _add_w(tok: str) -> Optional[int]:
        r = parse_reg(tok)
        if r is not None:
            writes.add(r)
        return r

    if m == "ldi" and len(ops) == 2:
        _add_w(ops[0])
    elif m == "mov" and len(ops) == 2:
        _add_r(ops[1])
        _add_w(ops[0])
    elif m == "movw" and len(ops) == 2:
        rd, rs = parse_reg(ops[0]), parse_reg(ops[1])
        if rs is not None and rs % 2 == 0:
            reads.update((rs, rs + 1))
        if rd is not None and rd % 2 == 0:
            writes.update((rd, rd + 1))
    elif m == "clr" and len(ops) == 1:
        _add_w(ops[0])
    elif m == "eor" and len(ops) == 2:
        rd, rr = parse_reg(ops[0]), parse_reg(ops[1])
        if rd is not None and rd == rr:
            writes.add(rd)  # eor r, r == clr r (не читает старое значение!)
        else:
            if rd is not None:
                reads.add(rd)
                writes.add(rd)
            if rr is not None:
                reads.add(rr)
    elif m == "ser" and len(ops) == 1:
        _add_w(ops[0])
    elif m in ("add", "adc", "sub", "sbc", "and", "or") and len(ops) == 2:
        rd, rr = parse_reg(ops[0]), parse_reg(ops[1])
        if rd is not None:
            reads.add(rd)
            writes.add(rd)
        if rr is not None:
            reads.add(rr)
    elif m in ("subi", "sbci", "andi", "ori", "sbr", "cbr") and len(ops) == 2:
        rd = parse_reg(ops[0])
        if rd is not None:
            reads.add(rd)
            writes.add(rd)
    elif m in ("inc", "dec", "com", "neg", "lsl", "lsr", "rol", "ror", "asr", "swap", "bld") and ops:
        rd = parse_reg(ops[0])
        if rd is not None:
            reads.add(rd)
            writes.add(rd)
    elif m in ("cp", "cpc", "cpse") and len(ops) == 2:
        _add_r(ops[0])
        _add_r(ops[1])
    elif m in ("cpi", "tst", "bst", "sbrc", "sbrs") and ops:
        _add_r(ops[0])
    elif m in ("mul", "muls", "mulsu", "fmul", "fmuls", "fmulsu") and len(ops) == 2:
        _add_r(ops[0])
        _add_r(ops[1])
        writes.update((0, 1))
    elif m in ("adiw", "sbiw") and len(ops) == 2:
        rd = parse_reg(ops[0])
        if rd is not None and rd % 2 == 0:
            reads.update((rd, rd + 1))
            writes.update((rd, rd + 1))
    elif m == "in" and len(ops) == 2:
        _add_w(ops[0])
    elif m == "out" and len(ops) == 2:
        r = _add_r(ops[1])
        if r is not None:
            sinks.add(r)
    elif m == "lds" and len(ops) == 2:
        _add_w(ops[0])
    elif m == "sts" and len(ops) == 2:
        r = _add_r(ops[1])
        if r is not None:
            sinks.add(r)
    elif m == "ld" and len(ops) == 2:
        pt = parse_ptr_operand(ops[1])
        if pt is not None:
            lo, mode = pt
            reads.update((lo, lo + 1))
            if mode in ("+", "-"):
                writes.update((lo, lo + 1))
        _add_w(ops[0])
    elif m == "ldd" and len(ops) == 2:
        dp = parse_disp_operand(ops[1])
        if dp is not None:
            reads.update((dp[0], dp[0] + 1))
        _add_w(ops[0])
    elif m == "st" and len(ops) == 2:
        pt = parse_ptr_operand(ops[0])
        if pt is not None:
            lo, mode = pt
            reads.update((lo, lo + 1))
            if mode in ("+", "-"):
                writes.update((lo, lo + 1))
        r = _add_r(ops[1])
        if r is not None:
            sinks.add(r)
    elif m == "std" and len(ops) == 2:
        dp = parse_disp_operand(ops[0])
        if dp is not None:
            reads.update((dp[0], dp[0] + 1))
        r = _add_r(ops[1])
        if r is not None:
            sinks.add(r)
    elif m in ("lpm", "elpm"):
        if not ops:
            reads.update((30, 31))
            writes.add(0)
        elif len(ops) == 2:
            pt = parse_ptr_operand(ops[1])
            reads.update((30, 31))
            if pt is not None and pt[1] == "+":
                writes.update((30, 31))
            _add_w(ops[0])
    elif m == "push" and len(ops) == 1:
        _add_r(ops[0])
    elif m == "pop" and len(ops) == 1:
        _add_w(ops[0])
    elif m in ("ijmp", "icall", "eijmp", "eicall"):
        reads.update((30, 31))
        if m in ("icall", "eicall"):
            writes.update(_CALLER_SAVED)
            reads.update((22, 23, 24, 25))
    elif m in ("call", "rcall"):
        # По умолчанию считаем, что вызов перезаписывает caller-saved;
        # реальные аргументы уточняются через межпроцедурный шаг.
        writes.update(_CALLER_SAVED)
    elif m == "spm":
        reads.update((0, 1, 30, 31))

    return reads, writes, sinks


def _build_cfg(insns: Sequence[Any], label_to_addr: Dict[str, int]) -> List[BasicBlock]:
    n = len(insns)
    if n == 0:
        return []
    addr_to_idx: Dict[int, int] = {int(ins.addr): i for i, ins in enumerate(insns)}
    leaders: Set[int] = {0}

    for i, ins in enumerate(insns):
        m = ins.mnemonic
        if m in _RET_MNEMS or m in _UNCOND_JUMP_MNEMS:
            if m in ("jmp", "rjmp"):
                tgt = resolve_branch_target(ins, label_to_addr)
                if tgt is not None and tgt in addr_to_idx:
                    leaders.add(addr_to_idx[tgt])
            if i + 1 < n:
                leaders.add(i + 1)
        elif is_cond_branch(m):
            tgt = resolve_branch_target(ins, label_to_addr)
            if tgt is not None and tgt in addr_to_idx:
                leaders.add(addr_to_idx[tgt])
            if i + 1 < n:
                leaders.add(i + 1)
        elif m in _SKIP_MNEMS:
            if i + 1 < n:
                leaders.add(i + 1)
            if i + 2 < n:
                leaders.add(i + 2)

    sorted_leaders = sorted(leaders)
    start_to_bid = {st: bid for bid, st in enumerate(sorted_leaders)}
    blocks: List[BasicBlock] = []
    for bid, st in enumerate(sorted_leaders):
        en = sorted_leaders[bid + 1] if bid + 1 < len(sorted_leaders) else n
        blocks.append(BasicBlock(block_id=bid, start=st, end=en))

    for blk in blocks:
        last_idx = blk.end - 1
        last = insns[last_idx]
        m = last.mnemonic
        succ_starts: List[int] = []
        if m in _RET_MNEMS or m in ("ijmp", "eijmp"):
            pass
        elif m in ("jmp", "rjmp"):
            tgt = resolve_branch_target(last, label_to_addr)
            if tgt is not None and tgt in addr_to_idx:
                succ_starts.append(addr_to_idx[tgt])
        elif is_cond_branch(m):
            tgt = resolve_branch_target(last, label_to_addr)
            if tgt is not None and tgt in addr_to_idx:
                succ_starts.append(addr_to_idx[tgt])
            if last_idx + 1 < n:
                succ_starts.append(last_idx + 1)
        elif m in _SKIP_MNEMS:
            if last_idx + 1 < n:
                succ_starts.append(last_idx + 1)
            if last_idx + 2 < n:
                succ_starts.append(last_idx + 2)
        else:
            if last_idx + 1 < n:
                succ_starts.append(last_idx + 1)

        seen_s: Set[int] = set()
        for ss in succ_starts:
            sbid = start_to_bid.get(ss)
            if sbid is not None and sbid not in seen_s:
                seen_s.add(sbid)
                blk.succs.append(sbid)
                blocks[sbid].preds.append(blk.block_id)

    return blocks


def _transfer_insn(
    ins: Any,
    regs: List[int],
    carry: int,
    pair_base: Dict[int, int],
    pending_subi: Dict[int, int],
    flash_bytes: Optional[Dict[int, int]] = None,
) -> Tuple[int, Dict[int, int], Dict[int, int]]:
    """Выполняет один шаг распространения констант для AVR-инструкции (мутирует `regs`)."""
    m = ins.mnemonic
    ops = ins.operands
    if ins.is_raw:
        return carry, pair_base, pending_subi

    pb = dict(pair_base)
    ps = dict(pending_subi)

    def _inv_pair(r: int) -> None:
        lo = r & ~1
        pb.pop(lo, None)
        if r % 2 == 0:
            ps.pop(r, None)
        else:
            ps.pop(r - 1, None)

    if m == "ldi" and len(ops) == 2:
        rd, iv = parse_reg(ops[0]), parse_imm(ops[1])
        if rd is not None:
            regs[rd] = (iv & 0xFF) if iv is not None else TOP
            _inv_pair(rd)
    elif m == "mov" and len(ops) == 2:
        rd, rs = parse_reg(ops[0]), parse_reg(ops[1])
        if rd is not None:
            regs[rd] = regs[rs] if rs is not None else TOP
            _inv_pair(rd)
    elif m == "movw" and len(ops) == 2:
        rd, rs = parse_reg(ops[0]), parse_reg(ops[1])
        if rd is not None and rd % 2 == 0:
            if rs is not None and rs % 2 == 0:
                regs[rd] = regs[rs]
                regs[rd + 1] = regs[rs + 1]
                if rs in pb:
                    pb[rd] = pb[rs]
                else:
                    pb.pop(rd, None)
            else:
                regs[rd] = TOP
                regs[rd + 1] = TOP
                pb.pop(rd, None)
            ps.pop(rd, None)
    elif m == "clr" and len(ops) == 1:
        rd = parse_reg(ops[0])
        if rd is not None:
            regs[rd] = 0
            _inv_pair(rd)
        # CLR = EOR Rd,Rd: флаг переноса не меняется.
    elif m in ("sec", "clc"):
        carry = 1 if m == "sec" else 0
    elif m in ("bset", "bclr") and len(ops) == 1:
        if parse_imm(ops[0]) == 0:
            carry = 1 if m == "bset" else 0
    elif m == "out" and len(ops) == 2 and parse_imm(ops[0]) == 0x3F:
        carry = TOP
    elif m == "sts" and len(ops) == 2 and parse_imm(ops[0]) == 0x5F:
        carry = TOP
    elif m == "ser" and len(ops) == 1:
        rd = parse_reg(ops[0])
        if rd is not None:
            regs[rd] = 0xFF
            _inv_pair(rd)
    elif m == "eor" and len(ops) == 2:
        rd, rr = parse_reg(ops[0]), parse_reg(ops[1])
        if rd is not None:
            if rd == rr:
                regs[rd] = 0
            elif rr is not None and regs[rd] >= 0 and regs[rr] >= 0:
                regs[rd] = (regs[rd] ^ regs[rr]) & 0xFF
            else:
                regs[rd] = TOP
            _inv_pair(rd)
    elif m == "add" and len(ops) == 2:
        rd, rr = parse_reg(ops[0]), parse_reg(ops[1])
        if rd is not None:
            if rr is not None and regs[rd] >= 0 and regs[rr] >= 0:
                s = regs[rd] + regs[rr]
                regs[rd] = s & 0xFF
                carry = 1 if s > 0xFF else 0
                _inv_pair(rd)
            else:
                # Сохраняем базу для `ldi r30, lo; ldi r31, hi; add r30, idx; adc r31, r1`
                saved_base = get_pair_const(regs, rd) if rd in (24, 26, 28, 30) else None
                regs[rd] = TOP
                carry = TOP
                _inv_pair(rd)
                if saved_base is not None:
                    pb[rd] = saved_base
    elif m == "adc" and len(ops) == 2:
        rd, rr = parse_reg(ops[0]), parse_reg(ops[1])
        if rd is not None:
            if rr is not None and regs[rd] >= 0 and regs[rr] >= 0 and carry in (0, 1):
                s = regs[rd] + regs[rr] + carry
                regs[rd] = s & 0xFF
                carry = 1 if s > 0xFF else 0
                _inv_pair(rd)
            else:
                # Сохраняем `pb[rd-1]` если это `adc r31, r1` (или `adc r31, idx_hi`)
                keep_base = pb.get(rd - 1) if rd in (25, 27, 29, 31) else None
                regs[rd] = TOP
                carry = TOP
                _inv_pair(rd)
                if keep_base is not None:
                    pb[rd - 1] = keep_base
    elif m == "sub" and len(ops) == 2:
        rd, rr = parse_reg(ops[0]), parse_reg(ops[1])
        if rd is not None:
            if rd == rr:
                regs[rd] = 0
                carry = 0
            elif rr is not None and regs[rd] >= 0 and regs[rr] >= 0:
                d = regs[rd] - regs[rr]
                carry = 1 if d < 0 else 0
                regs[rd] = d & 0xFF
            else:
                regs[rd] = TOP
                carry = TOP
            _inv_pair(rd)
    elif m == "subi" and len(ops) == 2:
        rd, iv = parse_reg(ops[0]), parse_imm(ops[1])
        if rd is not None and iv is not None:
            iv &= 0xFF
            if regs[rd] >= 0:
                d = regs[rd] - iv
                carry = 1 if d < 0 else 0
                regs[rd] = d & 0xFF
                _inv_pair(rd)
            else:
                regs[rd] = TOP
                carry = TOP
                _inv_pair(rd)
                if rd % 2 == 0:
                    ps[rd] = iv
        elif rd is not None:
            regs[rd] = TOP
            carry = TOP
            _inv_pair(rd)
    elif m == "sbci" and len(ops) == 2:
        rd, iv = parse_reg(ops[0]), parse_imm(ops[1])
        if rd is not None and iv is not None:
            iv &= 0xFF
            if regs[rd] >= 0 and carry in (0, 1):
                d = regs[rd] - iv - carry
                carry = 1 if d < 0 else 0
                regs[rd] = d & 0xFF
                _inv_pair(rd)
            else:
                lo_sub = ps.pop(rd - 1, None) if rd % 2 == 1 else None
                regs[rd] = TOP
                carry = TOP
                _inv_pair(rd)
                if lo_sub is not None:
                    # `subi r30, lo(-base); sbci r31, hi(-base)` -> `r31:r30 += base`
                    imm16 = (iv << 8) | lo_sub
                    base_added = (0x10000 - imm16) & 0xFFFF
                    if base_added >= 0x0020:
                        pb[rd - 1] = base_added
        elif rd is not None:
            regs[rd] = TOP
            carry = TOP
            _inv_pair(rd)
    elif m == "sbc" and len(ops) == 2:
        rd, rr = parse_reg(ops[0]), parse_reg(ops[1])
        if rd is not None:
            if rr is not None and regs[rd] >= 0 and regs[rr] >= 0 and carry in (0, 1):
                d = regs[rd] - regs[rr] - carry
                carry = 1 if d < 0 else 0
                regs[rd] = d & 0xFF
            else:
                regs[rd] = TOP
                carry = TOP
            _inv_pair(rd)
    elif m in ("andi", "cbr") and len(ops) == 2:
        rd, iv = parse_reg(ops[0]), parse_imm(ops[1])
        if rd is not None:
            if iv is not None:
                mask = (~iv & 0xFF) if m == "cbr" else (iv & 0xFF)
                if mask == 0:
                    regs[rd] = 0
                elif regs[rd] >= 0:
                    regs[rd] = regs[rd] & mask
                else:
                    regs[rd] = TOP
            else:
                regs[rd] = TOP
            _inv_pair(rd)
    elif m in ("ori", "sbr") and len(ops) == 2:
        rd, iv = parse_reg(ops[0]), parse_imm(ops[1])
        if rd is not None:
            if iv is not None:
                mask = iv & 0xFF
                if mask == 0xFF:
                    regs[rd] = 0xFF
                elif regs[rd] >= 0:
                    regs[rd] = regs[rd] | mask
                else:
                    regs[rd] = TOP
            else:
                regs[rd] = TOP
            _inv_pair(rd)
    elif m == "and" and len(ops) == 2:
        rd, rr = parse_reg(ops[0]), parse_reg(ops[1])
        if rd is not None:
            if rr is not None and (regs[rd] == 0 or regs[rr] == 0):
                regs[rd] = 0
            elif rr is not None and regs[rd] >= 0 and regs[rr] >= 0:
                regs[rd] = regs[rd] & regs[rr]
            else:
                regs[rd] = TOP
            _inv_pair(rd)
    elif m == "or" and len(ops) == 2:
        rd, rr = parse_reg(ops[0]), parse_reg(ops[1])
        if rd is not None:
            if rr is not None and (regs[rd] == 0xFF or regs[rr] == 0xFF):
                regs[rd] = 0xFF
            elif rr is not None and regs[rd] >= 0 and regs[rr] >= 0:
                regs[rd] = regs[rd] | regs[rr]
            else:
                regs[rd] = TOP
            _inv_pair(rd)
    elif m == "inc" and len(ops) == 1:
        rd = parse_reg(ops[0])
        if rd is not None:
            regs[rd] = ((regs[rd] + 1) & 0xFF) if regs[rd] >= 0 else TOP
            _inv_pair(rd)
    elif m == "dec" and len(ops) == 1:
        rd = parse_reg(ops[0])
        if rd is not None:
            regs[rd] = ((regs[rd] - 1) & 0xFF) if regs[rd] >= 0 else TOP
            _inv_pair(rd)
    elif m == "com" and len(ops) == 1:
        rd = parse_reg(ops[0])
        if rd is not None:
            regs[rd] = ((~regs[rd]) & 0xFF) if regs[rd] >= 0 else TOP
            _inv_pair(rd)
            carry = 1  # COM всегда устанавливает C
    elif m == "neg" and len(ops) == 1:
        rd = parse_reg(ops[0])
        if rd is not None:
            if regs[rd] >= 0:
                regs[rd] = (-regs[rd]) & 0xFF
                carry = 1 if regs[rd] != 0 else 0
            else:
                regs[rd] = TOP
                carry = TOP
            _inv_pair(rd)
    elif m == "lsl" and len(ops) == 1:
        rd = parse_reg(ops[0])
        if rd is not None:
            if regs[rd] >= 0:
                carry = (regs[rd] >> 7) & 1
                regs[rd] = (regs[rd] << 1) & 0xFF
            else:
                carry = TOP
                regs[rd] = TOP
            _inv_pair(rd)
    elif m == "lsr" and len(ops) == 1:
        rd = parse_reg(ops[0])
        if rd is not None:
            if regs[rd] >= 0:
                carry = regs[rd] & 1
                regs[rd] = (regs[rd] >> 1) & 0xFF
            else:
                carry = TOP
                regs[rd] = TOP
            _inv_pair(rd)
    elif m == "swap" and len(ops) == 1:
        rd = parse_reg(ops[0])
        if rd is not None:
            if regs[rd] >= 0:
                regs[rd] = ((regs[rd] & 0x0F) << 4) | ((regs[rd] >> 4) & 0x0F)
            else:
                regs[rd] = TOP
            _inv_pair(rd)
    elif m in ("adiw", "sbiw") and len(ops) == 2:
        rd, iv = parse_reg(ops[0]), parse_imm(ops[1])
        if rd is not None and rd % 2 == 0:
            cur16 = get_pair_const(regs, rd)
            if cur16 is not None and iv is not None:
                res16 = (cur16 + iv) if m == "adiw" else (cur16 - iv)
                carry = 1 if (res16 > 0xFFFF or res16 < 0) else 0
                regs[rd] = res16 & 0xFF
                regs[rd + 1] = (res16 >> 8) & 0xFF
            else:
                regs[rd] = TOP
                regs[rd + 1] = TOP
                carry = TOP
            pb.pop(rd, None)
            ps.pop(rd, None)
    elif m in _CALL_MNEMS:
        for r in _CALLER_SAVED:
            regs[r] = TOP
            _inv_pair(r)
        regs[1] = 0  # AVR-GCC ABI: r1 == 0 после вызова
        carry = TOP
        ps.clear()
    elif m in ("ld", "lpm", "elpm") and len(ops) == 2:
        rd = parse_reg(ops[0])
        pt = parse_ptr_operand(ops[1])
        old_ptr = get_pair_const(regs, 30) if m == "lpm" else None
        if rd is not None:
            regs[rd] = flash_bytes[old_ptr] if m == "lpm" and flash_bytes is not None and old_ptr in flash_bytes else TOP
            _inv_pair(rd)
        if pt is not None and pt[1] in ("+", "-"):
            lo, mode = pt
            cur16 = get_pair_const(regs, lo)
            if cur16 is not None:
                nv = (cur16 + 1) & 0xFFFF if mode == "+" else (cur16 - 1) & 0xFFFF
                regs[lo] = nv & 0xFF
                regs[lo + 1] = (nv >> 8) & 0xFF
            else:
                regs[lo] = TOP
                regs[lo + 1] = TOP
            pb.pop(lo, None)
    elif m in ("lpm", "elpm") and not ops:
        flash_addr = get_pair_const(regs, 30) if m == "lpm" else None
        regs[0] = flash_bytes.get(flash_addr, TOP) if flash_bytes is not None and flash_addr is not None else TOP
        _inv_pair(0)
    elif m == "st" and len(ops) == 2:
        pt = parse_ptr_operand(ops[0])
        if pt is not None and pt[1] in ("+", "-"):
            lo, mode = pt
            cur16 = get_pair_const(regs, lo)
            if cur16 is not None:
                nv = (cur16 + 1) & 0xFFFF if mode == "+" else (cur16 - 1) & 0xFFFF
                regs[lo] = nv & 0xFF
                regs[lo + 1] = (nv >> 8) & 0xFF
            else:
                regs[lo] = TOP
                regs[lo + 1] = TOP
            pb.pop(lo, None)
    elif m in ("cp", "cpc", "cpi", "tst"):
        carry = TOP
    elif m in ("in", "lds", "ldd", "pop", "rol", "ror", "asr", "bld"):
        if ops:
            rd = parse_reg(ops[0])
            if rd is not None:
                regs[rd] = TOP
                _inv_pair(rd)
        if m in ("rol", "ror", "asr"):
            carry = TOP
    elif m in ("mul", "muls", "mulsu", "fmul", "fmuls", "fmulsu"):
        regs[0] = TOP
        regs[1] = TOP
        _inv_pair(0)
        carry = TOP

    return carry, pb, ps


def _detect_saved_and_fp(insns: Sequence[Any]) -> Tuple[Set[int], Set[int], bool, int]:
    """Определяет прологовые/эпилоговые push/pop и стековый фрейм на Y."""
    prologue_pushes: Dict[int, int] = {}  # reg -> insn_idx
    for i, ins in enumerate(insns[:24]):
        m = ins.mnemonic
        if m == "push" and len(ins.operands) == 1:
            r = parse_reg(ins.operands[0])
            if r is not None and r not in prologue_pushes:
                prologue_pushes[r] = i
        elif m in _CALL_MNEMS or is_cond_branch(m) or m in _UNCOND_JUMP_MNEMS or m in _RET_MNEMS:
            break

    epilogue_pops: Set[int] = set()
    tail_start = max(0, len(insns) - 24)
    for ins in insns[tail_start:]:
        if ins.mnemonic == "pop" and len(ins.operands) == 1:
            r = parse_reg(ins.operands[0])
            if r is not None:
                epilogue_pops.add(r)

    saved_regs = (set(prologue_pushes.keys()) & epilogue_pops) & _CALLEE_SAVED
    saved_push_indices = {prologue_pushes[r] for r in saved_regs}

    # Проверка стекового фрейма: `in r28, 0x3d; in r29, 0x3e`
    saw_spl = False
    saw_sph = False
    fp_idx = -1
    for i, ins in enumerate(insns[:24]):
        if ins.mnemonic == "in" and len(ins.operands) == 2:
            r = parse_reg(ins.operands[0])
            io_a = parse_imm(ins.operands[1])
            if r == 28 and io_a == 0x3D:
                saw_spl = True
                fp_idx = max(fp_idx, i)
            elif r == 29 and io_a == 0x3E:
                saw_sph = True
                fp_idx = max(fp_idx, i)
        elif ins.mnemonic in _CALL_MNEMS or is_cond_branch(ins.mnemonic) or ins.mnemonic in _RET_MNEMS:
            break

    has_fp = saw_spl and saw_sph
    frame_size = 0
    if has_fp:
        subi_lo: Optional[int] = None
        for ins in insns[fp_idx + 1 : fp_idx + 8]:
            if ins.mnemonic == "sbiw" and len(ins.operands) == 2 and parse_reg(ins.operands[0]) == 28:
                iv = parse_imm(ins.operands[1])
                if iv is not None and 0 < iv <= 512:
                    frame_size = iv
                    break
            elif ins.mnemonic == "subi" and len(ins.operands) == 2 and parse_reg(ins.operands[0]) == 28:
                subi_lo = parse_imm(ins.operands[1])
            elif ins.mnemonic == "sbci" and len(ins.operands) == 2 and parse_reg(ins.operands[0]) == 29 and subi_lo is not None:
                hi = parse_imm(ins.operands[1])
                if hi is not None:
                    sz = ((hi & 0xFF) << 8) | (subi_lo & 0xFF)
                    if 0 < sz <= 1024:
                        frame_size = sz
                    break

    return saved_regs, saved_push_indices, has_fp, frame_size


def _compute_ret_candidates(insns: Sequence[Any], saved_regs: Set[int], has_fp: bool) -> Set[int]:
    """Оценивает, какие регистры из r22..r25 могли быть вычислены как возвращаемое значение."""
    candidates: Set[int] = set()
    ret_indices = [i for i, ins in enumerate(insns) if ins.mnemonic == "ret"]
    for ri in ret_indices:
        # Идём назад от `ret` по линейному эпилогу (до 16 инструкций, не выходя за метку/прыжок)
        status: Dict[int, str] = {}  # reg -> 'val' | 'sink' | 'pop'
        for j in range(ri - 1, max(-1, ri - 18), -1):
            ins = insns[j]
            m = ins.mnemonic
            if m in _RET_MNEMS or m in _UNCOND_JUMP_MNEMS:
                break
            reads, writes, sinks = avr_insn_rw(ins)
            for r in sinks:
                if r in (22, 23, 24, 25) and r not in status:
                    status[r] = "sink"
            if m == "pop" and ops_reg(ins, 0) in (22, 23, 24, 25):
                r = ops_reg(ins, 0)
                if r is not None and r not in status:
                    status[r] = "pop"
                continue
            # `sts UDR0, r24` уже помечен как sink; `call` тоже перезаписывает r24 (возможно возвращая его!)
            if m in _CALL_MNEMS:
                break
            for r in writes:
                if r in (22, 23, 24, 25) and r not in status:
                    status[r] = "val"
            if m in ("sts", "out", "st", "std"):
                continue
        for r, st in status.items():
            if st == "val" and r not in saved_regs and not (has_fp and r in (28, 29)):
                candidates.add(r)
    return candidates


def ops_reg(ins: Any, idx: int) -> Optional[int]:
    return parse_reg(ins.operands[idx]) if idx < len(ins.operands) else None


def analyze_function_dataflow(
    func_addr: str,
    insns: Sequence[Any],
    label_to_addr: Dict[str, int],
    *,
    flash_bytes: Optional[Dict[int, int]] = None,
) -> FunctionDataFlow:
    """Выполняет forward constant propagation и backward liveness для одной AVR-функции."""
    n = len(insns)
    if n == 0:
        return FunctionDataFlow(func_addr, [], [], [], [], set(), set())

    saved_regs, saved_push_indices, has_fp, frame_size = _detect_saved_and_fp(insns)
    ret_cands = _compute_ret_candidates(insns, saved_regs, has_fp)

    # Проверяем наличие 32-битного сложения/сравнения r25:r22 (признак uint32_t arg0)
    has_32bit_arg0 = False
    for ins in insns:
        if ins.mnemonic in ("adc", "sbc", "cpc") and len(ins.operands) == 2:
            rd = parse_reg(ins.operands[0])
            if rd == 24:
                has_32bit_arg0 = True
                break

    if n > _MAX_WORKLIST_INSNS:
        # Быстрый 1-проходный режим для гигантских неразбитых функций
        regs = [TOP] * 32
        regs[1] = 0
        carry = TOP
        pb: Dict[int, int] = {}
        ps: Dict[int, int] = {}
        regs_before: List[Tuple[int, ...]] = []
        pb_before: List[Dict[int, int]] = []
        seen_written: Set[int] = set()
        live_in: Set[int] = set()
        for i, ins in enumerate(insns):
            regs_before.append(tuple(regs))
            pb_before.append(dict(pb))
            reads, writes, _ = avr_insn_rw(ins)
            if i not in saved_push_indices:
                for r in reads:
                    if r not in seen_written and r not in saved_regs and r not in (0, 1):
                        live_in.add(r)
            seen_written.update(writes)
            carry, pb, ps = _transfer_insn(ins, regs, carry, pb, ps, flash_bytes)
        return FunctionDataFlow(
            func_addr=func_addr,
            blocks=[BasicBlock(0, 0, n)],
            regs_before=regs_before,
            pair_base_before=pb_before,
            live_after=[0] * n,
            live_in_entry=live_in,
            saved_regs=saved_regs,
            has_frame_pointer=has_fp,
            stack_frame_size=frame_size,
            ret_candidate_regs=ret_cands,
            has_32bit_arg0=has_32bit_arg0,
            simplified=True,
        )

    blocks = _build_cfg(insns, label_to_addr)
    nb = len(blocks)

    # --- 1) Forward constant propagation (worklist) ---
    in_regs: List[List[int]] = [[UNDEF] * 32 for _ in range(nb)]
    in_carry: List[int] = [UNDEF] * nb
    in_pb: List[Optional[Dict[int, int]]] = [None] * nb

    in_regs[0] = [TOP] * 32
    in_regs[0][1] = 0  # AVR-GCC ABI: r1 == 0
    in_carry[0] = TOP
    in_pb[0] = {}

    wl: deque[int] = deque([0])
    in_wl: Set[int] = {0}
    max_iters = max(256, nb * 24)
    iters = 0

    while wl and iters < max_iters:
        iters += 1
        bid = wl.popleft()
        in_wl.discard(bid)
        blk = blocks[bid]

        cur_r = list(in_regs[bid])
        cur_c = in_carry[bid]
        cur_pb = dict(in_pb[bid] or {})
        cur_ps: Dict[int, int] = {}
        for i in range(blk.start, blk.end):
            cur_c, cur_pb, cur_ps = _transfer_insn(insns[i], cur_r, cur_c, cur_pb, cur_ps, flash_bytes)

        for sbid in blk.succs:
            changed = False
            sr = in_regs[sbid]
            for r in range(32):
                mv = meet_val(sr[r], cur_r[r])
                if mv != sr[r]:
                    sr[r] = mv
                    changed = True
            mc = meet_val(in_carry[sbid], cur_c)
            if mc != in_carry[sbid]:
                in_carry[sbid] = mc
                changed = True
            if in_pb[sbid] is None:
                in_pb[sbid] = dict(cur_pb)
                changed = True
            else:
                spb = in_pb[sbid]
                assert spb is not None
                for k in list(spb.keys()):
                    if cur_pb.get(k) != spb[k]:
                        del spb[k]
                        changed = True
            if changed and sbid not in in_wl:
                wl.append(sbid)
                in_wl.add(sbid)

    # Собираем `regs_before` и `pair_base_before` для каждой инструкции
    default_top = tuple(0 if r == 1 else TOP for r in range(32))
    regs_before = [default_top] * n
    pb_before = [{} for _ in range(n)]
    for blk in blocks:
        if in_regs[blk.block_id][0] == UNDEF and blk.block_id != 0:
            cur_r = list(default_top)
            cur_c = TOP
            cur_pb = {}
        else:
            cur_r = [TOP if v == UNDEF else v for v in in_regs[blk.block_id]]
            cur_c = TOP if in_carry[blk.block_id] == UNDEF else in_carry[blk.block_id]
            cur_pb = dict(in_pb[blk.block_id] or {})
        cur_ps = {}
        for i in range(blk.start, blk.end):
            regs_before[i] = tuple(cur_r)
            pb_before[i] = dict(cur_pb)
            cur_c, cur_pb, cur_ps = _transfer_insn(insns[i], cur_r, cur_c, cur_pb, cur_ps, flash_bytes)

    # --- 2) Backward liveness (битовые маски r0..r31) ---
    blk_use = [0] * nb
    blk_def = [0] * nb
    rw_cache: List[Tuple[int, int]] = []
    for i, ins in enumerate(insns):
        reads, writes, _ = avr_insn_rw(ins)
        if i in saved_push_indices:
            reads = set()
        rm = 0
        for r in reads:
            rm |= 1 << r
        wm = 0
        for r in writes:
            wm |= 1 << r
        rw_cache.append((rm, wm))

    for blk in blocks:
        u = 0
        d = 0
        for i in range(blk.start, blk.end):
            rm, wm = rw_cache[i]
            u |= rm & ~d
            d |= wm
        blk_use[blk.block_id] = u
        blk_def[blk.block_id] = d

    live_in_b = [0] * nb
    live_out_b = [0] * nb
    bwl: deque[int] = deque(range(nb - 1, -1, -1))
    in_bwl: Set[int] = set(range(nb))
    biters = 0
    while bwl and biters < max_iters:
        biters += 1
        bid = bwl.popleft()
        in_bwl.discard(bid)
        lo = 0
        for sbid in blocks[bid].succs:
            lo |= live_in_b[sbid]
        li = blk_use[bid] | (lo & ~blk_def[bid])
        if lo != live_out_b[bid] or li != live_in_b[bid]:
            live_out_b[bid] = lo
            live_in_b[bid] = li
            for pbid in blocks[bid].preds:
                if pbid not in in_bwl:
                    bwl.append(pbid)
                    in_bwl.add(pbid)

    live_after = [0] * n
    for blk in blocks:
        cur = live_out_b[blk.block_id]
        for i in range(blk.end - 1, blk.start - 1, -1):
            live_after[i] = cur
            rm, wm = rw_cache[i]
            cur = rm | (cur & ~wm)

    entry_mask = live_in_b[0]
    live_in_entry = {
        r for r in range(32)
        if (entry_mask & (1 << r)) and r not in saved_regs and r not in (0, 1, 28, 29)
    }

    return FunctionDataFlow(
        func_addr=func_addr,
        blocks=blocks,
        regs_before=regs_before,
        pair_base_before=pb_before,
        live_after=live_after,
        live_in_entry=live_in_entry,
        saved_regs=saved_regs,
        has_frame_pointer=has_fp,
        stack_frame_size=frame_size,
        ret_candidate_regs=ret_cands,
        has_32bit_arg0=has_32bit_arg0,
        simplified=False,
    )


def infer_function_signature(
    df: FunctionDataFlow,
    *,
    caller_ret_reads_mask: int = 0,
    has_callers: bool = False,
    func_name: str = "",
) -> FunctionSignature:
    """Выводит C-прототип AVR-GCC ABI по результатам Data-Flow и точкам вызова."""
    li = df.live_in_entry
    params: List[Tuple[str, str, Tuple[int, ...]]] = []

    if df.has_32bit_arg0 and {22, 23, 24, 25}.issubset(li):
        params.append(("uint32_t", "arg0", (22, 23, 24, 25)))
        start_slot = 2
    else:
        start_slot = 0

    for lo, hi in _ABI_SLOTS[start_slot:]:
        has_lo = lo in li
        has_hi = hi in li
        if has_lo and has_hi:
            params.append(("uint16_t", f"arg{len(params)}", (lo, hi)))
        elif has_lo:
            params.append(("uint8_t", f"arg{len(params)}", (lo,)))
        else:
            break

    # Осмысленные имена первого параметра для типовых распознанных функций
    fn_low = func_name.lower()
    if len(params) == 1:
        t0, _n0, r0 = params[0]
        if t0 == "uint8_t" and fn_low.startswith("uart") and "putc" in fn_low:
            params[0] = (t0, "ch", r0)
        elif t0 == "uint8_t" and "spi_transfer" in fn_low:
            params[0] = (t0, "byte", r0)
        elif t0 == "uint16_t" and "delay" in fn_low:
            params[0] = (t0, "count", r0)

    # Возвращаемое значение
    ret_type = "void"
    conf = "medium"
    if has_callers:
        if (caller_ret_reads_mask & 0x03C00000) == 0x03C00000 and {22, 23, 24, 25}.issubset(df.ret_candidate_regs):
            ret_type = "uint32_t"
            conf = "high"
        elif (caller_ret_reads_mask & ((1 << 24) | (1 << 25))) == ((1 << 24) | (1 << 25)):
            ret_type = "uint16_t"
            conf = "high"
        elif caller_ret_reads_mask & (1 << 24):
            ret_type = "uint8_t"
            conf = "high"
        elif 24 in df.ret_candidate_regs and 25 in df.ret_candidate_regs and fn_low.startswith("adc_read"):
            ret_type = "uint16_t"
            conf = "medium"
    else:
        if {24, 25}.issubset(df.ret_candidate_regs):
            ret_type = "uint16_t"
            conf = "medium"
        elif 24 in df.ret_candidate_regs:
            ret_type = "uint8_t"
            conf = "medium"
        else:
            conf = "low"

    return FunctionSignature(return_type=ret_type, params=params, confidence=conf)
