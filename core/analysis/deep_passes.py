"""
Проходы глубокого статического анализа AVR (Stage 6B, без Qt):

1. `DataFlowAndAbiPass` — распространение констант и liveness, расшифровка
   битовых масок SFR (`format_bitmask`), уточнение UART `UBRR` и вложенных
   задержек `_delay_ms`, polling-циклы и находки `wdt_busy_wait`, вывод
   сигнатур AVR-GCC ABI и аннотация константных аргументов на вызовах.
2. `StructuresAndTablesPass` — детектор `switch/case` (`ijmp`/таблица переходов
   и каскады `cpi+breq`), стековые фреймы и `struct` по `ldd`/`std` (`Y+k`/`Z+k`),
   а также константные таблицы во Flash (`PROGMEM` через `lpm`/`elpm`).
"""

from __future__ import annotations

import re
import struct
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

from core.analysis.analysis_db import normalize_address
from core.analysis.dataflow import (
    FunctionDataFlow,
    FunctionSignature,
    analyze_function_dataflow,
    get_pair_const,
    infer_function_signature,
    is_cond_branch,
    parse_disp_operand,
    parse_imm,
    parse_reg,
    resolve_branch_target,
)
from core.analysis.static_analyzer import (
    AnalysisContext,
    AnalysisPass,
    ParsedInsn,
    _CALL_MNEMS,
    _nearest_std_baud,
)

_MAX_SWITCH_CASES = 64
_MAX_PROGMEM_BYTES = 128
_SKIP_MASK_REGS = frozenset({"SREG", "SPL", "SPH", "RAMPZ", "EIND"})
_PRINTABLE_MIN = 0x20
_PRINTABLE_MAX = 0x7E


def _label_addr_ints(ctx: AnalysisContext) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for lbl, ah in ctx.label_to_addr.items():
        try:
            out[lbl] = int(ah, 16)
        except ValueError:
            pass
    return out


def _is_special_func(name: str) -> bool:
    return (
        name == "reset_handler"
        or name == "main"
        or name.startswith(("ISR_", "__vector_", "__do_", "__ctors", "__dtors", "__bad_interrupt", "__tablejump"))
    )


def _fmt_const_arg(val: int, width: int, string_by_addr: Dict[int, str]) -> str:
    if width == 2 and val in string_by_addr:
        return f'"{string_by_addr[val][:28]}" (0x{val:04X})'
    if width == 1:
        if _PRINTABLE_MIN <= val <= _PRINTABLE_MAX:
            ch = chr(val).replace("'", "\\'")
            return f"0x{val:02X} ('{ch}')"
        return f"0x{val:02X} ({val})" if val >= 10 else str(val)
    if width == 2:
        return f"0x{val:04X} ({val})" if val >= 10 else str(val)
    return f"0x{val:08X}"


class DataFlowAndAbiPass(AnalysisPass):
    """Проход 4: Data-Flow (константы + liveness), SFR-маски, polling/WDT, AVR-GCC ABI."""

    name = "dataflow_abi"

    def run(self, ctx: AnalysisContext) -> None:
        if ctx.architecture != "avr":
            return

        lbl_ints = _label_addr_ints(ctx)

        # 1) Внутрипроцедурный Data-Flow для каждой функции
        for fn_addr, insns in sorted(ctx.func_insns.items()):
            ctx.check_cancelled()
            df = analyze_function_dataflow(fn_addr, insns, lbl_ints)
            ctx.func_df[fn_addr] = df

        # 2) Собираем вызовы: (callee_addr_hex -> [(caller_addr_hex, call_idx)])
        calls_to: Dict[str, List[Tuple[str, int]]] = defaultdict(list)
        calls_from: Dict[str, List[Tuple[int, str]]] = defaultdict(list)
        for fn_addr, insns in ctx.func_insns.items():
            for i, ins in enumerate(insns):
                if ins.mnemonic in ("call", "rcall"):
                    tgt = resolve_branch_target(ins, lbl_ints)
                    if tgt is not None:
                        _, tgt_hex = normalize_address(tgt)
                        if tgt_hex in ctx.func_insns:
                            calls_to[tgt_hex].append((fn_addr, i))
                            calls_from[fn_addr].append((i, tgt_hex))

        # 3) SFR-маски, polling-циклы, WDT busy-wait, уточнённый UART и вложенные задержки
        for fn_addr, insns in sorted(ctx.func_insns.items()):
            ctx.check_cancelled()
            df = ctx.func_df[fn_addr]
            self._annotate_sfr_masks(ctx, insns, df)
            self._detect_uart_from_df(ctx, fn_addr, insns, df)
            self._detect_nested_delay(ctx, fn_addr, insns, df, lbl_ints)
            self._detect_polling_and_wdt(ctx, fn_addr, insns, lbl_ints)

        # 4) Вывод сигнатур AVR-GCC ABI (с 1 доп. итерацией проброса аргументов через wrapper)
        caller_ret_masks: Dict[str, int] = defaultdict(int)
        for callee_hex, sites in calls_to.items():
            mask = 0
            for caller_hex, cidx in sites:
                cdf = ctx.func_df.get(caller_hex)
                if cdf and not cdf.simplified and 0 <= cidx < len(cdf.live_after):
                    mask |= cdf.live_after[cidx]
            caller_ret_masks[callee_hex] = mask

        sigs: Dict[str, FunctionSignature] = {}
        for _iter in range(2):
            changed = False
            for fn_addr in sorted(ctx.func_df.keys()):
                df = ctx.func_df[fn_addr]
                # Проброс: если fn вызывает callee до записи r24/r25, а callee читает их
                extra_li: Set[int] = set()
                if _iter == 1 and fn_addr in calls_from and not df.simplified:
                    insns = ctx.func_insns[fn_addr]
                    for cidx, callee_hex in calls_from[fn_addr]:
                        csig = sigs.get(callee_hex)
                        if not csig:
                            continue
                        regs_b = df.regs_before[cidx]
                        for _ct, _pn, pregs in csig.params:
                            for pr in pregs:
                                # Неизвестный перед вызовом и ни разу не записан линейно до вызова
                                if regs_b[pr] < 0 and pr not in df.saved_regs and pr not in (0, 1, 28, 29):
                                    if not any(
                                        insns[k].mnemonic in ("ldi", "in", "lds", "ld", "ldd", "lpm", "mov", "movw", "clr", "ser", "pop", "call", "rcall")
                                        and insns[k].operands and parse_reg(insns[k].operands[0]) == pr
                                        for k in range(cidx)
                                    ):
                                        extra_li.add(pr)
                if extra_li and not extra_li.issubset(df.live_in_entry):
                    df.live_in_entry |= extra_li
                    changed = True

                orig_name = ctx.func_name_by_addr.get(fn_addr, "")
                new_sig = infer_function_signature(
                    df,
                    caller_ret_reads_mask=caller_ret_masks.get(fn_addr, 0),
                    has_callers=bool(calls_to.get(fn_addr)),
                    func_name=orig_name,
                )
                prev = sigs.get(fn_addr)
                if prev is None or prev.return_type != new_sig.return_type or len(prev.params) != len(new_sig.params):
                    sigs[fn_addr] = new_sig
                    changed = True
            if not changed:
                break

        ctx.func_signatures.update(sigs)

        # 5) Аннотация константных аргументов на местах вызова
        for fn_addr, insns in sorted(ctx.func_insns.items()):
            df = ctx.func_df[fn_addr]
            for i, ins in enumerate(insns):
                if ins.mnemonic not in ("call", "rcall"):
                    continue
                tgt = resolve_branch_target(ins, lbl_ints)
                if tgt is None:
                    continue
                _, tgt_hex = normalize_address(tgt)
                csig = sigs.get(tgt_hex)
                if not csig or not csig.params:
                    continue
                regs_b = df.regs_before[i]
                arg_strs: List[str] = []
                has_string = False
                for _ct, pname, pregs in csig.params:
                    w = len(pregs)
                    val: Optional[int] = None
                    if w == 1 and regs_b[pregs[0]] >= 0:
                        val = regs_b[pregs[0]]
                    elif w == 2:
                        val = get_pair_const(regs_b, pregs[0])
                    elif w == 4 and all(regs_b[r] >= 0 for r in pregs):
                        val = regs_b[pregs[0]] | (regs_b[pregs[1]] << 8) | (regs_b[pregs[2]] << 16) | (regs_b[pregs[3]] << 24)
                    if val is None:
                        arg_strs.append("?")
                    else:
                        if w == 2 and val in ctx.string_by_addr:
                            has_string = True
                        arg_strs.append(f"{pname}={_fmt_const_arg(val, w, ctx.string_by_addr)}")
                if any(a != "?" for a in arg_strs):
                    ctx.add_comment(
                        ins.addr_hex,
                        f"аргументы: {', '.join(arg_strs)}",
                        kind="eol",
                        verbosity="compact" if has_string else "verbose",
                    )

    def _annotate_sfr_masks(self, ctx: AnalysisContext, insns: List[ParsedInsn], df: FunctionDataFlow) -> None:
        hw = ctx.hw_defs
        for i, ins in enumerate(insns):
            m, ops = ins.mnemonic, ins.operands
            if len(ops) != 2 or m not in ("out", "sts"):
                continue
            addr = parse_imm(ops[0])
            rn = parse_reg(ops[1])
            if addr is None or rn is None:
                continue
            ri = hw.lookup_io(addr) if m == "out" else hw.lookup_mem(addr)
            if ri is None or ri.name in _SKIP_MASK_REGS:
                continue
            val = df.regs_before[i][rn]
            if val < 0:
                continue
            # Для UDR/UBRR/OCR битовая маска не нужна — показываем просто число/символ
            if ri.name.startswith(("UBRR", "OCR", "TCNT", "ICR", "EEAR", "EEDR")):
                ctx.add_comment(ins.addr_hex, f"= 0x{val:02X} ({val})", kind="eol", verbosity="verbose")
                continue
            if ri.name.startswith("UDR"):
                ctx.add_comment(
                    ins.addr_hex,
                    f"отправка {_fmt_const_arg(val, 1, {})}",
                    kind="eol",
                    verbosity="compact",
                )
                ctx.sfr_masks_decoded += 1
                continue
            decoded = hw.format_bitmask(ri, val, f_cpu=ctx.f_cpu)
            if "(" in decoded:
                ctx.add_comment(ins.addr_hex, f"= {decoded}", kind="eol", verbosity="compact")
                ctx.sfr_masks_decoded += 1
            else:
                ctx.add_comment(ins.addr_hex, f"= {decoded}", kind="eol", verbosity="verbose")

    def _detect_uart_from_df(
        self,
        ctx: AnalysisContext,
        fn_addr: str,
        insns: List[ParsedInsn],
        df: FunctionDataFlow,
    ) -> None:
        hw = ctx.hw_defs
        ubrr_l: Dict[int, Tuple[int, str]] = {}
        ubrr_h: Dict[int, int] = {}
        u2x: Dict[int, bool] = {}
        for i, ins in enumerate(insns):
            if ins.mnemonic in ("sts", "out") and len(ins.operands) == 2:
                a = parse_imm(ins.operands[0])
                rn = parse_reg(ins.operands[1])
                if a is None or rn is None:
                    continue
                ri = hw.lookup_mem(a) if ins.mnemonic == "sts" else hw.lookup_io(a)
                if ri is None:
                    continue
                val = df.regs_before[i][rn]
                if val < 0:
                    continue
                ml = re.fullmatch(r"UBRR(\d?)L", ri.name)
                mh = re.fullmatch(r"UBRR(\d?)H", ri.name)
                ma = re.fullmatch(r"UCSR(\d?)A", ri.name)
                if ml:
                    uidx = int(ml.group(1) or "0")
                    ubrr_l[uidx] = (val, ins.addr_hex)
                elif mh:
                    uidx = int(mh.group(1) or "0")
                    ubrr_h[uidx] = val
                elif ma:
                    uidx = int(ma.group(1) or "0")
                    u2x[uidx] = bool(val & 0x02)

        for uidx, (lo, ah) in ubrr_l.items():
            hi = ubrr_h.get(uidx, 0)
            ubrr = (hi << 8) | lo
            div = 8 if u2x.get(uidx, False) else 16
            if ctx.f_cpu <= 0:
                continue
            baud = ctx.f_cpu / (div * (ubrr + 1))
            std = _nearest_std_baud(baud)
            shown = std if std is not None else int(round(baud))
            if 150 <= shown <= 2_000_000:
                ctx.func_df_baud[fn_addr] = (uidx, shown)
                ctx.add_comment(
                    ah,
                    f"UART{uidx} UBRR={ubrr} ({'U2X' if div == 8 else '1x'}) ≈ {shown} бод @ {ctx.f_cpu // 1_000_000} MHz",
                    kind="eol",
                    verbosity="compact",
                )
                return

    def _detect_nested_delay(
        self,
        ctx: AnalysisContext,
        fn_addr: str,
        insns: List[ParsedInsn],
        df: FunctionDataFlow,
        lbl_ints: Dict[str, int],
    ) -> None:
        """Распознаёт 2- и 3-уровневый цикл `_delay_ms` (`avr-libc`)."""
        if ctx.f_cpu <= 0:
            return
        n = len(insns)
        for i in range(n - 3):
            ins = insns[i]
            # Паттерн `subi r24, 1; sbci r25, 0; sbci r18, 0; brne .-8` (5 тактов/итерация)
            if (
                ins.mnemonic == "subi" and len(ins.operands) == 2 and parse_imm(ins.operands[1]) == 1
                and insns[i + 1].mnemonic == "sbci" and len(insns[i + 1].operands) == 2 and parse_imm(insns[i + 1].operands[1]) == 0
                and insns[i + 2].mnemonic == "sbci" and len(insns[i + 2].operands) == 2 and parse_imm(insns[i + 2].operands[1]) == 0
                and insns[i + 3].mnemonic == "brne"
            ):
                r0 = parse_reg(ins.operands[0])
                r1 = parse_reg(insns[i + 1].operands[0])
                r2 = parse_reg(insns[i + 2].operands[0])
                tgt = resolve_branch_target(insns[i + 3], lbl_ints)
                if r0 is not None and r1 is not None and r2 is not None and tgt == ins.addr and i > 0:
                    # Берём значения из состояния перед циклом (i-1 или i если нет другого входа)
                    pre = df.regs_before[max(0, i - 1)]
                    # После `ldi` перед циклом значения видны напрямую в предшественниках
                    vals = self._lookup_loop_init_regs(insns, i, (r0, r1, r2))
                    if vals is not None:
                        cnt = vals[0] | (vals[1] << 8) | (vals[2] << 16)
                        if cnt >= 100:
                            ms = (cnt * 5.0) / ctx.f_cpu * 1000.0
                            txt = f"_delay_ms: {cnt} итер. ≈ {ms:.1f} мс" if ms >= 1.0 else f"_delay_us: {cnt} итер. ≈ {ms * 1000:.0f} мкс"
                            ctx.add_comment(ins.addr_hex, txt, kind="eol", verbosity="compact")
                            ctx.func_df_delay_ms.setdefault(fn_addr, ms)
                    _ = pre
                continue

            # Паттерн `sbiw r24, 1; brne .-4` внутри внешнего `dec r18; brne ...`
            if ins.mnemonic == "sbiw" and len(ins.operands) == 2 and parse_imm(ins.operands[1]) == 1:
                rn = parse_reg(ins.operands[0])
                if rn in (24, 26, 28, 30) and insns[i + 1].mnemonic == "brne":
                    tgt_in = resolve_branch_target(insns[i + 1], lbl_ints)
                    if tgt_in == ins.addr and insns[i + 2].mnemonic in ("dec", "subi") and insns[i + 3].mnemonic == "brne":
                        ro = parse_reg(insns[i + 2].operands[0]) if insns[i + 2].operands else None
                        tgt_out = resolve_branch_target(insns[i + 3], lbl_ints)
                        if ro is not None and tgt_out is not None and tgt_out <= ins.addr:
                            vals = self._lookup_loop_init_regs(insns, i, (rn, rn + 1, ro))
                            if vals is not None:
                                inner = (vals[1] << 8) | vals[0]
                                outer = vals[2] or 256
                                inner_eff = inner or 65536
                                cycles = outer * (inner_eff * 4 + 4)
                                ms = cycles / ctx.f_cpu * 1000.0
                                if ms >= 0.05:
                                    txt = f"вложенная задержка ({outer}×{inner_eff}) ≈ {ms:.1f} мс"
                                    ctx.add_comment(ins.addr_hex, txt, kind="eol", verbosity="compact")
                                    ctx.func_df_delay_ms.setdefault(fn_addr, ms)

    @staticmethod
    def _lookup_loop_init_regs(insns: List[ParsedInsn], loop_idx: int, regs: Tuple[int, ...]) -> Optional[Tuple[int, ...]]:
        found: Dict[int, int] = {}
        for k in range(loop_idx - 1, max(-1, loop_idx - 10), -1):
            ins = insns[k]
            if ins.mnemonic == "ldi" and len(ins.operands) == 2:
                r = parse_reg(ins.operands[0])
                iv = parse_imm(ins.operands[1])
                if r in regs and iv is not None and r not in found:
                    found[r] = iv & 0xFF
            elif ins.mnemonic == "clr" and len(ins.operands) == 1:
                r = parse_reg(ins.operands[0])
                if r in regs and r not in found:
                    found[r] = 0
            elif ins.mnemonic in _CALL_MNEMS or ins.mnemonic in ("ret", "reti", "rjmp", "jmp"):
                break
        if all(r in found for r in regs):
            return tuple(found[r] for r in regs)
        return None

    def _detect_polling_and_wdt(
        self,
        ctx: AnalysisContext,
        fn_addr: str,
        insns: List[ParsedInsn],
        lbl_ints: Dict[str, int],
    ) -> None:
        hw = ctx.hw_defs
        addr_to_idx = {ins.addr: i for i, ins in enumerate(insns)}
        reported_loops: Set[str] = set()
        n = len(insns)

        for i, ins in enumerate(insns):
            if ins.mnemonic not in ("rjmp", "jmp", "brne", "breq"):
                continue
            tgt = resolve_branch_target(ins, lbl_ints)
            if tgt is None or tgt > ins.addr or (ins.addr - tgt) > 32:
                continue
            tidx = addr_to_idx.get(tgt)
            if tidx is None or tidx > i:
                continue

            body = insns[tidx : i + 1]
            body_mnems = {b.mnemonic for b in body}
            has_wdr = "wdr" in body_mnems
            has_call = bool(body_mnems & _CALL_MNEMS)
            start_hex = insns[tidx].addr_hex
            if start_hex in reported_loops:
                continue

            # 1) Polling I/O бита: `sbis/sbic io, b; rjmp .-4`
            if ins.mnemonic == "rjmp" and len(body) == 2 and body[0].mnemonic in ("sbis", "sbic") and len(body[0].operands) == 2:
                io_a = parse_imm(body[0].operands[0])
                bit = parse_imm(body[0].operands[1])
                ri = hw.lookup_io(io_a) if io_a is not None else None
                if ri is not None and bit is not None:
                    want = "1" if body[0].mnemonic == "sbis" else "0"
                    blbl = hw.bit_label(ri, bit).split(" (", 1)[0]
                    ctx.add_comment(start_hex, f"ждать {ri.name}.{blbl} == {want}", kind="eol", verbosity="compact")
                    ctx.busy_waits_found += 1
                    reported_loops.add(start_hex)
                    if ctx.wdt_used_anywhere:
                        ctx.pending_findings.append((
                            start_hex,
                            "MEDIUM",
                            "wdt_busy_wait",
                            f"Цикл ожидания {ri.name}.{blbl} == {want} без WDR и таймаута при активном Watchdog.",
                        ))
                    continue

            # 2) Polling через `lds/in r, REG; sbrs/sbrc r, b; rjmp .-8`
            if (
                ins.mnemonic == "rjmp"
                and len(body) == 3
                and body[0].mnemonic in ("lds", "in")
                and body[1].mnemonic in ("sbrs", "sbrc")
                and len(body[0].operands) == 2
                and len(body[1].operands) == 2
            ):
                r_load = parse_reg(body[0].operands[0])
                r_test = parse_reg(body[1].operands[0])
                reg_a = parse_imm(body[0].operands[1])
                bit = parse_imm(body[1].operands[1])
                if r_load is not None and r_load == r_test and reg_a is not None and bit is not None:
                    ri = hw.lookup_mem(reg_a) if body[0].mnemonic == "lds" else hw.lookup_io(reg_a)
                    if ri is not None:
                        want = "1" if body[1].mnemonic == "sbrs" else "0"
                        blbl = hw.bit_label(ri, bit).split(" (", 1)[0]
                        ctx.add_comment(start_hex, f"ждать {ri.name}.{blbl} == {want}", kind="eol", verbosity="compact")
                        ctx.busy_waits_found += 1
                        reported_loops.add(start_hex)
                        if ctx.wdt_used_anywhere:
                            ctx.pending_findings.append((
                                start_hex,
                                "MEDIUM",
                                "wdt_busy_wait",
                                f"Цикл ожидания {ri.name}.{blbl} == {want} без WDR и таймаута при активном Watchdog.",
                            ))
                        continue

            # 3) Чистый бесконечный цикл `rjmp .` / `rjmp self` (1–2 инструкции) без WDR и вызовов
            if ins.mnemonic == "rjmp" and len(body) == 1 and not has_wdr and not has_call:
                fn_name = ctx.func_name_by_addr.get(fn_addr, "")
                if not fn_name.startswith("__bad_interrupt"):
                    ctx.add_comment(start_hex, "бесконечный цикл (halt)", kind="eol", verbosity="compact")
                    ctx.busy_waits_found += 1
                    reported_loops.add(start_hex)
                    if ctx.wdt_used_anywhere:
                        ctx.pending_findings.append((
                            start_hex,
                            "LOW",
                            "wdt_busy_wait",
                            f"Бесконечный цикл {start_hex} без WDR (при включённом Watchdog вызовет сброс МК).",
                        ))


class StructuresAndTablesPass(AnalysisPass):
    """Проход 6: switch/case (`ijmp` и `cpi+breq`), структуры (`ldd`/`std`) и PROGMEM-таблицы (`lpm`)."""

    name = "structs_tables_switch"

    def run(self, ctx: AnalysisContext) -> None:
        if ctx.architecture != "avr":
            return

        lbl_ints = _label_addr_ints(ctx)

        # Собираем байты из всех .byte-строк на случай отсутствия BinaryInspector
        raw_byte_map = _collect_raw_bytes(ctx)
        label_addr_set = set(lbl_ints.values())

        # 1) Детектор switch/case
        for fn_addr, insns in sorted(ctx.func_insns.items()):
            ctx.check_cancelled()
            df = ctx.func_df.get(fn_addr)
            fn_name = ctx.func_name_by_addr.get(fn_addr, fn_addr)
            if df is not None:
                self._detect_table_switches(ctx, fn_name, insns, df, lbl_ints, raw_byte_map)
            self._detect_cascade_switches(ctx, fn_name, insns, lbl_ints)

        # 2) Стековые фреймы и структуры (ldd / std)
        self._detect_frames_and_structs(ctx)

        # 3) Константные таблицы во Flash (PROGMEM / lpm / elpm)
        self._detect_progmem_tables(ctx, raw_byte_map, label_addr_set)

    def _detect_table_switches(
        self,
        ctx: AnalysisContext,
        fn_name: str,
        insns: List[ParsedInsn],
        df: FunctionDataFlow,
        lbl_ints: Dict[str, int],
        raw_byte_map: Dict[int, int],
    ) -> None:
        n = len(insns)
        for i, ins in enumerate(insns):
            is_tablejump = ins.mnemonic in ("ijmp", "eijmp")
            if not is_tablejump and ins.mnemonic in ("rcall", "call", "jmp", "rjmp") and ins.operands:
                if ins.operands[0].startswith("__tablejump"):
                    is_tablejump = True
            if not is_tablejump:
                continue

            # Ищем базу таблицы Z в окне до 12 инструкций назад (в `lpm r0, Z+; lpm r31, Z; mov r30, r0; ijmp`
            # база в `pair_base_before` была за 2–4 инструкции до `ijmp`!)
            tbl_base: Optional[int] = None
            is_word_table = True
            for k in range(i, max(-1, i - 14), -1):
                if insns[k].mnemonic == "ijmp" and k != i:
                    break
                pb = df.pair_base_before[k]
                if 30 in pb:
                    tbl_base = pb[30]
                    break
                zc = get_pair_const(df.regs_before[k], 30)
                if zc is not None and zc >= 0x0040 and k < i:
                    tbl_base = zc
                    break
                if k != i and insns[k].mnemonic in _CALL_MNEMS:
                    break

            if tbl_base is None:
                ctx.add_comment(ins.addr_hex, "косвенный переход (возможный switch/указатель на функцию)", kind="eol", verbosity="verbose")
                continue

            # В `avr-gcc` `subi r30, lo8(-(pm(jt)))` даёт word-адрес, но часто `lpm` требует byte-адрес.
            # Ищем верхнюю границу `cpi rX, N; brcc/brsh default`
            bound_n: Optional[int] = None
            min_case = 0
            switch_reg = "idx"
            for k in range(max(0, i - 24), i):
                bi = insns[k]
                if bi.mnemonic == "subi" and len(bi.operands) == 2 and parse_reg(bi.operands[0]) in (24, 22, 20, 18, 16, 17, 19, 21, 23, 25):
                    iv = parse_imm(bi.operands[1])
                    if iv is not None and 0 < iv <= 128 and k + 1 < i and insns[k + 1].mnemonic in ("cpi", "sbci"):
                        min_case = iv
                        switch_reg = bi.operands[0]
                if bi.mnemonic == "cpi" and len(bi.operands) == 2 and k + 1 < i and insns[k + 1].mnemonic in ("brcc", "brsh", "brge"):
                    iv = parse_imm(bi.operands[1])
                    if iv is not None and 2 <= iv <= _MAX_SWITCH_CASES:
                        bound_n = iv
                        switch_reg = bi.operands[0]

            # Пробуем прочитать до `bound_n` (или до _MAX_SWITCH_CASES) 16-бит записей
            limit = bound_n if bound_n is not None else 16
            targets: List[Tuple[int, int]] = []  # (case_val, byte_target)
            actual_byte_base = tbl_base
            data = _read_flash_bytes(ctx, raw_byte_map, tbl_base, limit * 2)
            if len(data) < 4 and tbl_base * 2 < 0x40000:
                data2 = _read_flash_bytes(ctx, raw_byte_map, tbl_base * 2, limit * 2)
                if len(data2) >= 4:
                    data = data2
                    actual_byte_base = tbl_base * 2

            for idx_c in range(len(data) // 2):
                w = struct.unpack_from("<H", data, idx_c * 2)[0]
                if w == 0xFFFF or w == 0x0000:
                    if bound_n is None:
                        break
                    continue
                cand_word = w * 2
                if cand_word in ctx.code_addrs:
                    targets.append((min_case + idx_c, cand_word))
                elif w in ctx.code_addrs and not is_word_table:
                    targets.append((min_case + idx_c, w))
                elif bound_n is not None:
                    # Запись указана, даже если цель вне разобранных code_addrs (например, .byte)
                    targets.append((min_case + idx_c, cand_word))
                else:
                    break

            if len(targets) < 2 and bound_n is None:
                continue

            _, tbl_hex = normalize_address(actual_byte_base)
            ctx.switch_table_addrs.add(actual_byte_base)
            cnt_shown = len(targets) if targets else (bound_n or 0)
            ctx.add_comment(
                ins.addr_hex,
                f"switch({switch_reg}): {cnt_shown} веток (таблица переходов {tbl_hex})",
                kind="pre",
                verbosity="compact",
            )
            ctx.add_xref(tbl_hex, ins.addr_hex, "switch", fn_name)
            ctx.add_comment(tbl_hex, f"таблица переходов switch ({cnt_shown} записей, {cnt_shown * 2} Б)", kind="pre", verbosity="compact")

            by_tgt: Dict[int, List[int]] = defaultdict(list)
            for cv, ta in targets:
                by_tgt[ta].append(cv)
            for ta, cvs in sorted(by_tgt.items()):
                _, ta_hex = normalize_address(ta)
                ctx.add_xref(ta_hex, ins.addr_hex, "switch", fn_name)
                if len(cvs) <= 4:
                    lbl = ", ".join(f"case {c}:" for c in cvs)
                else:
                    lbl = f"case {cvs[0]}..{cvs[-1]} ({len(cvs)}):"
                ctx.add_comment(ta_hex, f"switch -> {lbl}", kind="pre", verbosity="compact")
            ctx.switches_found += 1

    def _detect_cascade_switches(
        self,
        ctx: AnalysisContext,
        fn_name: str,
        insns: List[ParsedInsn],
        lbl_ints: Dict[str, int],
    ) -> None:
        """Находит каскад `cpi rX, C1; breq L1; cpi rX, C2; breq L2; ...` (>= 3 ветки)."""
        n = len(insns)
        i = 0
        while i + 5 < n:
            ins = insns[i]
            nxt = insns[i + 1]
            if ins.mnemonic != "cpi" or nxt.mnemonic != "breq" or len(ins.operands) != 2:
                i += 1
                continue
            reg = ins.operands[0].strip()
            cases: List[Tuple[int, int, str]] = []  # (val, target_addr, ins_addr_hex)
            j = i
            while j + 1 < n and insns[j].mnemonic == "cpi" and insns[j + 1].mnemonic == "breq":
                if len(insns[j].operands) != 2 or insns[j].operands[0].strip() != reg:
                    break
                cv = parse_imm(insns[j].operands[1])
                tgt = resolve_branch_target(insns[j + 1], lbl_ints)
                if cv is None or tgt is None:
                    break
                cases.append((cv, tgt, insns[j + 1].addr_hex))
                j += 2
            if len(cases) >= 3:
                vals_preview = ", ".join(str(c[0]) for c in cases[:8])
                if len(cases) > 8:
                    vals_preview += ", ..."
                ctx.add_comment(
                    ins.addr_hex,
                    f"switch({reg}): каскад из {len(cases)} веток ({vals_preview})",
                    kind="pre",
                    verbosity="compact",
                )
                for cv, tgt, br_hex in cases:
                    _, ta_hex = normalize_address(tgt)
                    ctx.add_comment(ta_hex, f"case {cv} (0x{cv:02X}):", kind="pre", verbosity="compact")
                ctx.switches_found += 1
                i = j
            else:
                i += 1

    def _detect_frames_and_structs(self, ctx: AnalysisContext) -> None:
        hw = ctx.hw_defs
        # base_sram_addr -> offset -> list[(addr_hex, is_write, reg_num)]
        const_accesses: Dict[int, Dict[int, List[Tuple[str, bool, Optional[int]]]]] = defaultdict(lambda: defaultdict(list))
        # Смежные пары (base, off) для объединения в uint16_t
        const_pairs16: Set[Tuple[int, int]] = set()

        for fn_addr, insns in sorted(ctx.func_insns.items()):
            df = ctx.func_df.get(fn_addr)
            if df is None:
                continue
            if df.has_frame_pointer and df.stack_frame_size > 0 and insns:
                ctx.add_comment(
                    insns[0].addr_hex,
                    f"стековый фрейм: {df.stack_frame_size} Б (Y = frame pointer)",
                    kind="pre",
                    verbosity="compact",
                )

            dyn_offsets: Dict[int, Set[int]] = defaultdict(set)  # ptr_lo -> {offsets}
            prev_access: Optional[Tuple[int, int, bool, int]] = None  # (base, off, is_write, ins_idx)

            for i, ins in enumerate(insns):
                m, ops = ins.mnemonic, ins.operands
                if m not in ("ldd", "std") or len(ops) != 2:
                    continue
                is_write = m == "std"
                dp = parse_disp_operand(ops[0] if is_write else ops[1])
                rn = parse_reg(ops[1] if is_write else ops[0])
                if dp is None:
                    continue
                ptr_lo, off = dp

                if ptr_lo == 28 and df.has_frame_pointer:
                    ctx.add_comment(ins.addr_hex, f"local_{off}", kind="eol", verbosity="verbose")
                    continue

                base = get_pair_const(df.regs_before[i], ptr_lo)
                if base is not None and hw.is_sram(base):
                    const_accesses[base][off].append((ins.addr_hex, is_write, rn))
                    if prev_access is not None:
                        pb, po, pw, pi = prev_access
                        if pb == base and pw == is_write and (i - pi) <= 2 and abs(off - po) == 1:
                            const_pairs16.add((base, min(off, po)))
                    prev_access = (base, off, is_write, i)
                else:
                    dyn_offsets[ptr_lo].add(off)
                    prev_access = None

            for ptr_lo, offs in dyn_offsets.items():
                if len(offs) >= 3:
                    ctx.func_extra_tags[fn_addr].append("struct_ptr")
                    for ins in insns:
                        if ins.mnemonic in ("ldd", "std") and len(ins.operands) == 2:
                            dp = parse_disp_operand(ins.operands[0] if ins.mnemonic == "std" else ins.operands[1])
                            if dp is not None and dp[0] == ptr_lo:
                                ctx.add_comment(ins.addr_hex, f"ptr->field_{dp[1]:02X}", kind="eol", verbosity="verbose")

        # Формируем `struct sram_XXXX_t` для константных баз с >= 2 различными смещениями
        for base, off_map in sorted(const_accesses.items()):
            if len(off_map) < 2:
                continue
            _, base_hex = normalize_address(base)
            tname = f"sram_{base:04x}_t"
            sname = f"g_struct_{base:04x}"

            sorted_offs = sorted(off_map.keys())
            fields: List[str] = []
            field_names: Dict[int, str] = {}
            cursor = 0
            skip_next: Set[int] = set()
            for off in sorted_offs:
                if off in skip_next:
                    continue
                if off > cursor:
                    gap = off - cursor
                    if gap == 1:
                        fields.append(f"    uint8_t _pad_{cursor:02x};")
                    else:
                        fields.append(f"    uint8_t _pad_{cursor:02x}[{gap}];")
                if (base, off) in const_pairs16 and (off + 1) in off_map:
                    fnm = f"field_{off:02x}"
                    fields.append(f"    uint16_t {fnm};")
                    field_names[off] = f"{fnm} [lo]"
                    field_names[off + 1] = f"{fnm} [hi]"
                    skip_next.add(off + 1)
                    cursor = off + 2
                else:
                    fnm = f"field_{off:02x}"
                    fields.append(f"    uint8_t {fnm};")
                    field_names[off] = fnm
                    cursor = off + 1

            tdef = f"struct {tname} {{\n" + "\n".join(fields) + "\n};"
            ctx.pending_types[tname] = (tdef, f"обнаружена по {len(sorted_offs)} смещениям от базы {base_hex}")
            ctx.pending_symbols[base] = (sname, f"struct {tname}", f"база структуры ({len(sorted_offs)} полей)")
            ctx.structs_found += 1

            for off, hits in off_map.items():
                flbl = field_names.get(off, f"field_{off:02x}")
                for ah, is_w, _rn in hits:
                    ctx.add_comment(ah, f"{sname}.{flbl}" + (" =" if is_w else ""), kind="eol", verbosity="compact")
                    ctx.add_xref(base_hex, ah, "write" if is_w else "read", ctx.addr_to_insn[int(ah, 16)].func_name if int(ah, 16) in ctx.addr_to_insn else "")

    def _detect_progmem_tables(
        self,
        ctx: AnalysisContext,
        raw_byte_map: Dict[int, int],
        label_addr_set: Set[int],
    ) -> None:
        # Собираем кандидаты (base_addr -> list[(lpm_addr_hex, fn_name)])
        candidates: Dict[int, List[Tuple[str, str]]] = defaultdict(list)
        for fn_addr, insns in sorted(ctx.func_insns.items()):
            df = ctx.func_df.get(fn_addr)
            if df is None:
                continue
            fn_name = ctx.func_name_by_addr.get(fn_addr, fn_addr)
            for i, ins in enumerate(insns):
                if ins.mnemonic not in ("lpm", "elpm"):
                    continue
                base = df.pair_base_before[i].get(30)
                if base is None:
                    base = get_pair_const(df.regs_before[i], 30)
                if base is None or base < 0x0020:
                    continue
                if base in ctx.switch_table_addrs or base in ctx.code_addrs:
                    continue
                candidates[base].append((ins.addr_hex, fn_name))

        for base, uses in sorted(candidates.items()):
            # Читаем до следующей метки/инструкции или _MAX_PROGMEM_BYTES
            raw = _read_flash_bytes(ctx, raw_byte_map, base, _MAX_PROGMEM_BYTES)
            if len(raw) < 4:
                continue
            trimmed = _trim_progmem_slice(raw, base, label_addr_set, ctx.code_addrs)
            if len(trimmed) < 4:
                continue

            _, base_hex = normalize_address(base)

            # Если это печатная NUL-терминированная ASCII-строка -> привязываем как строку
            nul_pos = trimmed.find(0)
            if nul_pos >= 4 and all(_PRINTABLE_MIN <= b <= _PRINTABLE_MAX or b in (9, 10, 13) for b in trimmed[:nul_pos]):
                text = trimmed[:nul_pos].decode("ascii", errors="replace").replace("\r", "\\r").replace("\n", "\\n")
                if len(text) > 48:
                    text = text[:45] + "..."
                if base not in ctx.string_by_addr:
                    ctx.string_by_addr[base] = text
                    ctx.strings_linked += 1
                for ah, fn_nm in uses:
                    ctx.add_comment(ah, f'PROGMEM строка {base_hex}: "{text}"', kind="eol", verbosity="compact")
                    ctx.add_xref(base_hex, ah, "string", fn_nm)
                continue

            # Пропускаем тривиальные нулевые/стёртые области
            if all(b in (0x00, 0xFF) for b in trimmed):
                continue

            tname = f"pgm_table_{base:04x}"
            if tname in ctx.pending_types:
                continue
            hex_items = ", ".join(f"0x{b:02X}" for b in trimmed)
            tdef = f"static const uint8_t {tname}[{len(trimmed)}] PROGMEM = {{ {hex_items} }};"
            preview = " ".join(f"{b:02X}" for b in trimmed[:12]) + (" ..." if len(trimmed) > 12 else "")
            ctx.pending_types[tname] = (tdef, f"PROGMEM-таблица @ {base_hex} ({len(trimmed)} Б)")
            ctx.progmem_tables_found += 1
            ctx.add_comment(base_hex, f"PROGMEM таблица {tname}[{len(trimmed)}]: {preview}", kind="pre", verbosity="compact")
            for ah, fn_nm in uses:
                ctx.add_comment(ah, f"чтение {tname} ({base_hex}, {len(trimmed)} Б)", kind="eol", verbosity="compact")
                ctx.add_xref(base_hex, ah, "data", fn_nm)


def _collect_raw_bytes(ctx: AnalysisContext) -> Dict[int, int]:
    out: Dict[int, int] = {}
    for ins in ctx.instructions:
        if not ins.is_raw or ins.mnemonic != ".byte":
            continue
        cur = ins.addr
        for part in ins.ops_raw.split(","):
            iv = parse_imm(part.strip())
            if iv is not None and 0 <= iv <= 0xFF:
                out[cur] = iv
                cur += 1
    return out


def _read_flash_bytes(ctx: AnalysisContext, raw_byte_map: Dict[int, int], start: int, max_len: int) -> bytes:
    if ctx.inspector is not None:
        try:
            res = ctx.inspector.read_bytes(start, max_len)
            data = res.get("data")
            if isinstance(data, (bytes, bytearray)) and data:
                return bytes(data)
        except Exception:
            pass
    buf = bytearray()
    for off in range(max_len):
        b = raw_byte_map.get(start + off)
        if b is None:
            break
        buf.append(b)
    return bytes(buf)


def _trim_progmem_slice(raw: bytes, base: int, label_addrs: Set[int], code_addrs: Set[int]) -> bytes:
    ff_run = 0
    end = len(raw)
    for i, b in enumerate(raw):
        if i > 0 and ((base + i) in label_addrs or (base + i) in code_addrs):
            end = i
            break
        if b == 0xFF:
            ff_run += 1
            if ff_run >= 8:
                end = i - ff_run + 1
                break
        else:
            ff_run = 0
    return raw[:max(0, end)]
