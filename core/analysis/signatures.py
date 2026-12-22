"""
Распознавание стандартных функций `avr-libc`, `libgcc` и Arduino Core
по сигнатурам (Stage 6C, без Qt).

Поддерживает два взаимодополняющих механизма:
1. Маскированные байтовые сигнатуры (`pattern_hex`, например `"90 e0 9b bd ?? ??"`) —
   проверяются по сырым байтам функции из `BinaryInspector` (или `.byte`).
2. Мнемонические сигнатуры (`mnemonic_seq`, список кортежей
   `(mnemonic, *operand_patterns)` с wildcard `"*"`) — работают даже без
   бинарного образа, прямо по разобранному ASM-листингу.

Также поддерживается загрузка пользовательских JSON-файлов сигнатур.
Результаты записываются проходом `SignatureMatchPass` строго в слой `"auto"`.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

MAX_SIGNATURE_FILE_BYTES = 4 * 1024 * 1024  # 4 МБ


@dataclass(frozen=True)
class FunctionSignatureRule:
    """Описание одной сигнатуры стандартной библиотечной функции."""

    name: str
    prototype: str
    category: str  # "crt" | "libgcc" | "avr_libc" | "arduino_core" | "custom"
    description: str
    arch: str = "avr"
    # Маскированная последовательность байт в hex (`??` — любой байт)
    pattern_hex: str = ""
    # Последовательность шаблонов инструкций, например `("lpm r0, z+", "st x+, r0", ...)`
    # либо с wildcard `*` на месте операнда / `...` (пропуск 0..4 инструкций)
    mnemonic_seq: Tuple[str, ...] = ()
    # Допустимый диапазон числа инструкций (0 = без ограничения)
    min_insns: int = 0
    max_insns: int = 0
    # Обязательные мнемоники в теле функции (доп. фильтр от ложных срабатываний)
    required_mnemonics: Tuple[str, ...] = ()
    # Точность: при конфликте побеждает правило с большим priority
    priority: int = 10


@dataclass(frozen=True)
class SignatureMatch:
    """Результат совпадения функции с библиотечной сигнатурой."""

    func_addr: str
    rule: FunctionSignatureRule
    matched_by: str  # "bytes" | "mnemonic"
    confidence: float


def _parse_hex_pattern(pattern_hex: str) -> List[Optional[int]]:
    tokens = re.split(r"[\s,]+", (pattern_hex or "").strip())
    out: List[Optional[int]] = []
    for tok in tokens:
        if not tok:
            continue
        if tok in ("??", "?", "**", ".."):
            out.append(None)
        elif re.fullmatch(r"[0-9a-fA-F]{2}", tok):
            out.append(int(tok, 16))
        else:
            raise ValueError(f"Недопустимый байт-токен в сигнатуре: {tok!r}")
    return out


def _match_bytes(data: bytes, compiled: Sequence[Optional[int]]) -> bool:
    if not compiled or len(data) < len(compiled):
        return False
    for b, exp in zip(data, compiled):
        if exp is not None and b != exp:
            return False
    return True


def _norm_insn_tokens(ins: Any) -> Tuple[str, Tuple[str, ...]]:
    mnem = str(getattr(ins, "mnemonic", "")).strip().lower()
    ops_raw = getattr(ins, "operands", ())
    ops = tuple(re.sub(r"\s+", "", str(o)).lower() for o in ops_raw)
    return mnem, ops


def _parse_pat_line(pat: str) -> Tuple[str, Tuple[str, ...]]:
    s = pat.strip().lower()
    parts = s.split(None, 1)
    mnem = parts[0]
    if len(parts) == 1:
        return mnem, ()
    ops = tuple(re.sub(r"\s+", "", p) for p in parts[1].split(",") if p.strip())
    return mnem, ops


def _op_matches(actual: str, expected: str) -> bool:
    if expected == "*":
        return True
    if expected == "<reg>":
        return bool(re.fullmatch(r"r([0-9]|[12][0-9]|3[01])", actual))
    if expected == "<imm>":
        return bool(re.fullmatch(r"(?:0x[0-9a-f]+|0b[01]+|[0-9]+)", actual))
    if expected == "<addr>":
        return bool(re.fullmatch(r"(?:0x[0-9a-f]+|[a-z_.][a-z0-9_.]*|[.][+-](?:0x[0-9a-f]+|[0-9]+))", actual))
    if actual == expected:
        return True
    if _is_num_tok(actual) and _is_num_tok(expected):
        return int(actual, 0) == int(expected, 0)
    return False


def _is_num_tok(tok: str) -> bool:
    return bool(re.fullmatch(r"(?:0x[0-9a-f]+|0b[01]+|[0-9]+)", tok))


def _insn_matches(actual: Tuple[str, Tuple[str, ...]], pat: str) -> bool:
    pm, pops = _parse_pat_line(pat)
    am, aops = actual
    if pm != "*" and am != pm:
        return False
    if not pops and pat.strip().endswith("*"):
        return True
    if not pops and am == pm:
        return len(aops) == 0
    if len(pops) == 1 and pops[0] == "...":
        return True
    if len(aops) != len(pops):
        return False
    return all(_op_matches(a, e) for a, e in zip(aops, pops))


def _match_mnemonic_seq(insns_tok: Sequence[Tuple[str, Tuple[str, ...]]], seq: Sequence[str], *, anchor_start: bool = False) -> bool:
    if not seq or not insns_tok:
        return False

    def _rec(ii: int, pi: int) -> bool:
        if pi == len(seq):
            return True
        pat = seq[pi].strip()
        if pat == "...":
            # Пропуск 0..4 инструкций
            for skip in range(0, min(5, len(insns_tok) - ii + 1)):
                if _rec(ii + skip, pi + 1):
                    return True
            return False
        if ii >= len(insns_tok):
            return False
        if _insn_matches(insns_tok[ii], pat):
            return _rec(ii + 1, pi + 1)
        return False

    if anchor_start:
        return _rec(0, 0)
    limit = max(1, len(insns_tok) - sum(1 for s in seq if s.strip() != "...") + 1)
    for start in range(limit):
        if _rec(start, 0):
            return True
    return False


# Встроенные проверенные сигнатуры `avr-libc` / `libgcc` / Arduino Core.
# Байтовые опкоды соответствуют little-endian 16-битным словам AVR.
BUILTIN_AVR_SIGNATURES: Tuple[FunctionSignatureRule, ...] = (
    # --- CRT / libgcc ---
    FunctionSignatureRule(
        name="__tablejump2__",
        prototype="void __tablejump2__(void)",
        category="libgcc",
        description="Хелпер libgcc для табличного перехода switch/case (lsl/rol/lpm/ijmp)",
        # lsl r30 (ee 0f); rol r31 (ff 1f); lpm r0, Z+ (05 90); lpm r31, Z (f4 91); mov r30, r0 (e0 2d); ijmp (09 94)
        pattern_hex="ee 0f ff 1f 05 90 f4 91 e0 2d 09 94",
        mnemonic_seq=("lsl r30", "rol r31", "lpm r0, z+", "lpm r31, z", "mov r30, r0", "ijmp"),
        max_insns=10,
        priority=30,
    ),
    FunctionSignatureRule(
        name="__tablejump__",
        prototype="void __tablejump__(void)",
        category="libgcc",
        description="Хелпер libgcc для табличного перехода switch/case (lpm/ijmp)",
        pattern_hex="05 90 f4 91 e0 2d 09 94",
        mnemonic_seq=("lpm r0, z+", "lpm r31, z", "mov r30, r0", "ijmp"),
        min_insns=4,
        max_insns=6,
        priority=25,
    ),
    FunctionSignatureRule(
        name="__do_copy_data",
        prototype="void __do_copy_data(void)",
        category="crt",
        description="CRT: копирование инициализированных данных (.data) из Flash в SRAM",
        mnemonic_seq=("lpm r0, z+", "st x+, r0", "cpi r26, <imm>", "cpc r27, *", "brne *"),
        max_insns=20,
        priority=30,
    ),
    FunctionSignatureRule(
        name="__do_clear_bss",
        prototype="void __do_clear_bss(void)",
        category="crt",
        description="CRT: обнуление секции .bss в SRAM (st X+, r1)",
        mnemonic_seq=("st x+, r1", "cpi r26, <imm>", "cpc r27, *", "brne *"),
        max_insns=14,
        priority=28,
    ),
    FunctionSignatureRule(
        name="__do_global_ctors",
        prototype="void __do_global_ctors(void)",
        category="crt",
        description="CRT: вызов глобальных C++ конструкторов (.ctors)",
        mnemonic_seq=("...", "eicall"),
        max_insns=0,  # не срабатывает по пустому seq — отфильтруем below
        priority=0,
    ),
    FunctionSignatureRule(
        name="__bad_interrupt",
        prototype="void __bad_interrupt(void)",
        category="crt",
        description="Обработчик незанятого вектора прерывания (переход/сброс)",
        pattern_hex="0c 94 00 00",
        mnemonic_seq=("jmp 0x0000",),
        min_insns=1,
        max_insns=1,
        priority=15,
    ),
    # --- avr-libc строковые и памяти ---
    FunctionSignatureRule(
        name="memcpy",
        prototype="void *memcpy(void *dst, const void *src, size_t n)",
        category="avr_libc",
        description="avr-libc: копирование блока памяти SRAM (n байт)",
        # movw r30, r22; movw r26, r24; rjmp +4; ld r0, Z+; st X+, r0; subi r20, 1; sbci r21, 0; brcc -10; ret
        mnemonic_seq=(
            "movw r30, r22",
            "movw r26, r24",
            "rjmp *",
            "ld r0, z+",
            "st x+, r0",
            "subi r20, 0x01",
            "sbci r21, 0x00",
            "brcc *",
            "ret",
        ),
        max_insns=14,
        priority=25,
    ),
    FunctionSignatureRule(
        name="memset",
        prototype="void *memset(void *dst, int val, size_t n)",
        category="avr_libc",
        description="avr-libc: заполнение блока памяти SRAM байтом val",
        mnemonic_seq=(
            "movw r30, r24",
            "rjmp *",
            "st z+, r22",
            "subi r20, 0x01",
            "sbci r21, 0x00",
            "brcc *",
            "ret",
        ),
        max_insns=12,
        priority=25,
    ),
    FunctionSignatureRule(
        name="strlen",
        prototype="size_t strlen(const char *s)",
        category="avr_libc",
        description="avr-libc: вычисление длины NUL-терминированной строки",
        mnemonic_seq=(
            "movw r30, r24",
            "ld r0, z+",
            "tst r0",
            "brne *",
            "...",
            "ret",
        ),
        max_insns=14,
        priority=22,
    ),
    FunctionSignatureRule(
        name="strcpy",
        prototype="char *strcpy(char *dst, const char *src)",
        category="avr_libc",
        description="avr-libc: копирование C-строки из src в dst",
        mnemonic_seq=(
            "movw r30, r22",
            "movw r26, r24",
            "ld r0, z+",
            "st x+, r0",
            "tst r0",
            "brne *",
            "ret",
        ),
        max_insns=12,
        priority=25,
    ),
    FunctionSignatureRule(
        name="strcmp",
        prototype="int strcmp(const char *s1, const char *s2)",
        category="avr_libc",
        description="avr-libc: лексикографическое сравнение двух C-строк",
        mnemonic_seq=(
            "movw r30, r24",
            "movw r26, r22",
            "ld r24, z+",
            "ld r0, x+",
            "sub r24, r0",
            "brne *",
            "tst r0",
            "brne *",
        ),
        max_insns=16,
        priority=24,
    ),
    FunctionSignatureRule(
        name="eeprom_read_byte",
        prototype="uint8_t eeprom_read_byte(const uint8_t *addr)",
        category="avr_libc",
        description="avr-libc: чтение одного байта из встроенного EEPROM",
        mnemonic_seq=("sbic 0x1f, 0x01", "rjmp *", "out 0x22, r25", "out 0x21, r24", "sbi 0x1f, 0x00", "in r24, 0x20"),
        max_insns=12,
        priority=26,
    ),
    FunctionSignatureRule(
        name="wdt_disable",
        prototype="void wdt_disable(void)",
        category="avr_libc",
        description="avr-libc: безопасное отключение сторожевого таймера (WDR + WDCE)",
        mnemonic_seq=("wdr", "...", "sts 0x0060, <reg>", "sts 0x0060, r1"),
        max_insns=18,
        required_mnemonics=("wdr",),
        priority=22,
    ),
    # --- libgcc деление/умножение ---
    FunctionSignatureRule(
        name="__udivmodhi4",
        prototype="uint16_t __udivmodhi4(uint16_t num, uint16_t den)",
        category="libgcc",
        description="libgcc: беззнаковое 16-битное деление с остатком",
        mnemonic_seq=("sub r26, r26", "sub r27, r27", "ldi r21, 0x11", "rjmp *"),
        max_insns=24,
        priority=26,
    ),
    FunctionSignatureRule(
        name="__udivmodqi4",
        prototype="uint8_t __udivmodqi4(uint8_t num, uint8_t den)",
        category="libgcc",
        description="libgcc: беззнаковое 8-битное деление с остатком",
        mnemonic_seq=("sub r25, r25", "ldi r23, 0x09", "rjmp *"),
        max_insns=18,
        priority=26,
    ),
    FunctionSignatureRule(
        name="__mulhi3",
        prototype="uint16_t __mulhi3(uint16_t a, uint16_t b)",
        category="libgcc",
        description="libgcc: программное 16-битное умножение (для AVR без MUL)",
        mnemonic_seq=("clr r27", "clr r26", "sbrc r24, 0"),
        max_insns=24,
        priority=24,
    ),
    # --- Arduino Core ---
    FunctionSignatureRule(
        name="millis",
        prototype="unsigned long millis(void)",
        category="arduino_core",
        description="Arduino Core: атомарное чтение 32-битного счётчика миллисекунд timer0_millis",
        mnemonic_seq=(
            "in <reg>, 0x3f",
            "cli",
            "lds r22, <imm>",
            "lds r23, <imm>",
            "lds r24, <imm>",
            "lds r25, <imm>",
            "out 0x3f, <reg>",
            "ret",
        ),
        min_insns=8,
        max_insns=14,
        required_mnemonics=("cli",),
        priority=26,
    ),
    FunctionSignatureRule(
        name="delayMicroseconds",
        prototype="void delayMicroseconds(unsigned int us)",
        category="arduino_core",
        description="Arduino Core: точная короткая задержка в микросекундах (цикл sbiw 4 такта)",
        mnemonic_seq=("sbiw r24, 0x01", "brne *", "ret"),
        min_insns=10,
        max_insns=26,
        required_mnemonics=("sbiw", "nop"),
        priority=18,
    ),
    FunctionSignatureRule(
        name="arduino_init",
        prototype="void init(void)",
        category="arduino_core",
        description="Arduino Core: инициализация таймеров, АЦП (/128) и сброс USART перед setup()",
        mnemonic_seq=("sei", "...", "out 0x24, <reg>", "...", "out 0x25, <reg>", "...", "sts 0x006e, <reg>"),
        min_insns=12,
        max_insns=80,
        required_mnemonics=("sei",),
        priority=19,
    ),
    FunctionSignatureRule(
        name="shiftOut",
        prototype="void shiftOut(uint8_t dataPin, uint8_t clockPin, uint8_t bitOrder, uint8_t val)",
        category="arduino_core",
        description="Arduino Core: программный последовательный вывод 8 бит",
        pattern_hex="",
        mnemonic_seq=(),
        priority=0,
    ),
)


class SignatureDatabase:
    """База маскированных байтовых и мнемонических сигнатур функций."""

    def __init__(self, rules: Optional[Sequence[FunctionSignatureRule]] = None):
        self.rules: List[FunctionSignatureRule] = []
        self._compiled_bytes: List[List[Optional[int]]] = []
        source = BUILTIN_AVR_SIGNATURES if rules is None else rules
        for r in source:
            if r.priority > 0 and (r.pattern_hex.strip() or r.mnemonic_seq):
                self.add_rule(r)
        self._sort_rules()

    def _sort_rules(self) -> None:
        paired = list(zip(self.rules, self._compiled_bytes))
        paired.sort(key=lambda pair: (-pair[0].priority, -len(pair[1]), -len(pair[0].mnemonic_seq)))
        self.rules = [p[0] for p in paired]
        self._compiled_bytes = [p[1] for p in paired]

    def add_rule(self, rule: FunctionSignatureRule) -> None:
        comp = _parse_hex_pattern(rule.pattern_hex) if rule.pattern_hex.strip() else []
        self.rules.append(rule)
        self._compiled_bytes.append(comp)

    @classmethod
    def from_json_file(cls, path: str | Path, *, include_builtin: bool = True) -> "SignatureDatabase":
        p = Path(path)
        size = p.stat().st_size
        if size > MAX_SIGNATURE_FILE_BYTES:
            raise ValueError(f"Файл сигнатур слишком велик ({size} Б > {MAX_SIGNATURE_FILE_BYTES} Б).")
        raw = json.loads(p.read_text(encoding="utf-8"))
        items = raw.get("signatures", raw) if isinstance(raw, dict) else raw
        if not isinstance(items, list):
            raise ValueError("JSON сигнатур должен содержать список объектов.")
        db = cls() if include_builtin else cls(rules=())
        for item in items:
            if not isinstance(item, dict) or not item.get("name"):
                continue
            seq_raw = item.get("mnemonic_seq") or ()
            req_raw = item.get("required_mnemonics") or ()
            rule = FunctionSignatureRule(
                name=str(item["name"]).strip(),
                prototype=str(item.get("prototype") or "").strip(),
                category=str(item.get("category") or "custom").strip(),
                description=str(item.get("description") or "").strip(),
                arch=str(item.get("arch") or "avr").strip().lower(),
                pattern_hex=str(item.get("pattern_hex") or ""),
                mnemonic_seq=tuple(str(x) for x in seq_raw),
                min_insns=int(item.get("min_insns") or 0),
                max_insns=int(item.get("max_insns") or 0),
                required_mnemonics=tuple(str(x).lower() for x in req_raw),
                priority=int(item.get("priority") or 20),
            )
            if rule.priority > 0 and (rule.pattern_hex.strip() or rule.mnemonic_seq):
                db.add_rule(rule)
        db._sort_rules()
        return db

    def match_function(
        self,
        func_addr: str,
        insns: Sequence[Any],
        *,
        arch: str = "avr",
        raw_bytes: Optional[bytes] = None,
    ) -> Optional[SignatureMatch]:
        """Возвращает наилучшее совпадение для функции или None."""
        code_insns = [ins for ins in insns if not getattr(ins, "is_raw", False)]
        n = len(code_insns)
        if n == 0:
            return None
        arch_low = arch.lower()
        mnem_set = {str(getattr(ins, "mnemonic", "")).lower() for ins in code_insns}
        toks = [_norm_insn_tokens(ins) for ins in code_insns]

        for rule, comp_bytes in zip(self.rules, self._compiled_bytes):
            if rule.arch != arch_low:
                continue
            if rule.min_insns and n < rule.min_insns:
                continue
            if rule.max_insns and n > rule.max_insns:
                continue
            if rule.required_mnemonics and not all(rm in mnem_set for rm in rule.required_mnemonics):
                continue

            if comp_bytes and raw_bytes and _match_bytes(raw_bytes, comp_bytes):
                return SignatureMatch(func_addr=func_addr, rule=rule, matched_by="bytes", confidence=0.95)
            if rule.mnemonic_seq and _match_mnemonic_seq(toks, rule.mnemonic_seq):
                return SignatureMatch(func_addr=func_addr, rule=rule, matched_by="mnemonic", confidence=0.88)
        return None


_DEFAULT_DB: Optional[SignatureDatabase] = None


def get_default_signature_db() -> SignatureDatabase:
    global _DEFAULT_DB
    if _DEFAULT_DB is None:
        _DEFAULT_DB = SignatureDatabase()
    return _DEFAULT_DB


def _taken_function_names(ctx: Any) -> Dict[str, set]:
    """Имена функций, уже занятые оригиналом, слоями user/imported/ai и текущим проходом."""
    taken: Dict[str, set] = {}
    for fn_addr, name in ctx.func_name_by_addr.items():
        taken.setdefault(name, set()).add(fn_addr)
    for fn in ctx.db.functions.values():
        taken.setdefault(fn.original_name, set()).add(fn.address_hex)
        resolved = ctx.db.resolve_function_name(fn.address_hex, hidden_layers=("auto",))
        taken.setdefault(str(resolved.get("name") or fn.original_name), set()).add(fn.address_hex)
    for fn_addr, (name, _rationale) in ctx.pending_func_names.items():
        taken.setdefault(name, set()).add(fn_addr)
    return taken


def run_signature_pass(ctx: Any, sig_db: Optional[SignatureDatabase] = None) -> int:
    """Проход сопоставления всех функций из `AnalysisContext` с базой сигнатур."""
    db = sig_db or getattr(ctx, "signature_db", None) or get_default_signature_db()
    matched = 0
    taken = _taken_function_names(ctx)
    for fn_addr, insns in sorted(ctx.func_insns.items()):
        ctx.check_cancelled()
        orig_name = ctx.func_name_by_addr.get(fn_addr, "")
        if orig_name == "reset_handler" or orig_name == "main" or orig_name.startswith(("ISR_", "__vector_")):
            continue
        raw_bytes: Optional[bytes] = None
        if ctx.inspector is not None and insns:
            try:
                res = ctx.inspector.read_bytes(int(insns[0].addr), 48)
                data = res.get("data")
                if isinstance(data, (bytes, bytearray)) and data:
                    raw_bytes = bytes(data)
            except Exception:
                raw_bytes = None
        hit = db.match_function(fn_addr, insns, arch=ctx.architecture, raw_bytes=raw_bytes)
        if hit is None:
            continue
        rule = hit.rule
        ctx.func_sig_matches[fn_addr] = hit
        # Одно правило может сработать на нескольких функциях (копии, inline-варианты):
        # имена должны оставаться уникальными, иначе C-скелет получает переопределения.
        previous = ctx.pending_func_names.get(fn_addr)
        if previous is not None:
            taken.get(previous[0], set()).discard(fn_addr)
        name = rule.name
        suffix = 2
        while taken.get(name, set()) - {fn_addr}:
            name = f"{rule.name}_{suffix}"
            suffix += 1
        taken.setdefault(name, set()).add(fn_addr)
        ctx.pending_func_names[fn_addr] = (
            name,
            f"сигнатура {rule.category} ({hit.matched_by}): {rule.description}",
        )
        ctx.func_extra_tags[fn_addr].extend(["library", rule.category])
        if rule.description:
            prev = ctx.pending_func_summaries.get(fn_addr)
            if prev is None:
                ctx.pending_func_summaries[fn_addr] = (
                    f"[SIG:{rule.category}] {rule.description}",
                    ["library", rule.category],
                )
            elif "[SIG:" not in prev[0]:
                ctx.pending_func_summaries[fn_addr] = (
                    f"[SIG:{rule.category}] {rule.description}\n{prev[0]}",
                    prev[1],
                )
        if insns:
            ctx.add_comment(
                insns[0].addr_hex,
                f"сигнатура [{rule.category}/{hit.matched_by}]: {rule.name} — {rule.description}",
                kind="pre",
                verbosity="compact",
            )
        matched += 1
    ctx.signatures_matched = matched
    return matched
