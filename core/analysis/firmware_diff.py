"""
Бинарный diff двух прошивок и «вычитание пустого скетча» Arduino
(Stage 6C, без Qt).

1. Побайтовый diff (`diff_firmware_files` / `diff_firmware_images`) — загружает
   `.hex`/`.bin`/`bytes` через `core.hex_utils.load_firmware_image` (с защитой
   от OOM), считает статистику сходства и группирует различия в компактные
   регионы `DiffRegion` (с опциональным пропуском стёртой Flash `0xFF`).
2. Функциональный diff / «вычитание пустого скетча» (`diff_disasm_functions`) —
   строит позиционно-независимый отпечаток (SHA-256) каждой функции из ASM
   (с нормализацией абсолютных адресов `call`/`rjmp`/`lds`/`sts` и сохранением
   SFR и констант), классифицирует функции целевой прошивки на:
   - `"base_exact"` — идентична функции из базового скетча/прошивки (ядро/библиотека);
   - `"modified"` — похожа (Jaccard по биграммам `>= 0.85`), но есть изменения;
   - `"user_code"` — отсутствует в базе (уникальный пользовательский код).
3. `apply_subtraction_to_db` — помечает функции тегами `base_sketch`/`library`/
   `user_code`/`modified` в `AnalysisDB` (слой `"auto"`, одной транзакцией).
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from core.analysis.analysis_db import AnalysisDB, normalize_address
from core.hex_utils import FirmwareImage, load_firmware_image

_LABEL_RE = re.compile(r"^([A-Za-z_.$][A-Za-z0-9_.$]*):\s*(?:;.*)?$")
_ADDR_RE = re.compile(r";\s*0x([0-9a-fA-F]+)")
_INSN_RE = re.compile(r"^\s*([A-Za-z.][A-Za-z0-9_.]*)(?:\s+(.*))?$")
_HEX_RE = re.compile(r"0x[0-9a-fA-F]+")
_REL_RE = re.compile(r"\.[+-](?:0x[0-9a-fA-F]+|[0-9]+)")
_CALL_JUMP_MNEMS = frozenset({"call", "rcall", "jmp", "rjmp", "bl", "blx", "b", "jal"})
_MEM_DIRECT_MNEMS = frozenset({"lds", "sts"})


@dataclass(frozen=True)
class DiffRegion:
    start: int
    end: int  # исключительно
    kind: str  # "changed" | "added" | "removed"
    preview_base: str = ""
    preview_target: str = ""

    @property
    def length(self) -> int:
        return max(0, self.end - self.start)


@dataclass
class BinaryDiffReport:
    base_label: str
    target_label: str
    base_bytes: int = 0
    target_bytes: int = 0
    identical_bytes: int = 0
    changed_bytes: int = 0
    only_in_base: int = 0
    only_in_target: int = 0
    erased_skipped: int = 0
    regions: List[DiffRegion] = field(default_factory=list)

    @property
    def similarity_pct(self) -> float:
        denom = self.identical_bytes + self.changed_bytes + self.only_in_base + self.only_in_target
        if denom == 0:
            return 100.0
        return round((self.identical_bytes / denom) * 100.0, 2)

    def format_summary(self) -> str:
        return (
            f"Бинарный diff: {self.base_label} -> {self.target_label}\n"
            f"Сходство: {self.similarity_pct:.2f}% | совпало: {self.identical_bytes} Б, "
            f"изменено: {self.changed_bytes} Б, добавлено: {self.only_in_target} Б, "
            f"удалено: {self.only_in_base} Б (пропущено 0xFF: {self.erased_skipped} Б)\n"
            f"Регионов различий: {len(self.regions)}"
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "base_label": self.base_label,
            "target_label": self.target_label,
            "base_bytes": self.base_bytes,
            "target_bytes": self.target_bytes,
            "identical_bytes": self.identical_bytes,
            "changed_bytes": self.changed_bytes,
            "only_in_base": self.only_in_base,
            "only_in_target": self.only_in_target,
            "erased_skipped": self.erased_skipped,
            "similarity_pct": self.similarity_pct,
            "regions": [
                {
                    "start": f"0x{r.start:04X}",
                    "end": f"0x{r.end:04X}",
                    "length": r.length,
                    "kind": r.kind,
                    "preview_base": r.preview_base,
                    "preview_target": r.preview_target,
                }
                for r in self.regions
            ],
        }


def _image_to_byte_map(img: FirmwareImage) -> Dict[int, int]:
    if img.byte_map is not None:
        return dict(img.byte_map)
    raw = img.raw_bytes or b""
    base = img.base_addr
    return {base + i: b for i, b in enumerate(raw)}


def _fmt_preview(bmap: Dict[int, int], start: int, end: int, limit: int = 12) -> str:
    items: List[str] = []
    for a in range(start, min(end, start + limit)):
        if a in bmap:
            items.append(f"{bmap[a]:02X}")
    txt = " ".join(items)
    if (end - start) > limit:
        txt += " ..."
    return txt


def diff_firmware_images(
    base_img: FirmwareImage,
    target_img: FirmwareImage,
    *,
    base_label: str = "base",
    target_label: str = "target",
    ignore_erased: bool = True,
    merge_gap: int = 4,
    max_regions: int = 2000,
) -> BinaryDiffReport:
    """Сравнивает два загруженных `FirmwareImage` побайтно с объединением близких различий."""
    mb = _image_to_byte_map(base_img)
    mt = _image_to_byte_map(target_img)
    rep = BinaryDiffReport(
        base_label=base_label,
        target_label=target_label,
        base_bytes=len(mb),
        target_bytes=len(mt),
    )

    all_addrs = sorted(set(mb.keys()) | set(mt.keys()))
    raw_diffs: List[Tuple[int, str]] = []  # (addr, kind)
    for a in all_addrs:
        in_b = a in mb
        in_t = a in mt
        vb = mb.get(a)
        vt = mt.get(a)
        if ignore_erased:
            if in_b and not in_t and vb == 0xFF:
                rep.erased_skipped += 1
                continue
            if in_t and not in_b and vt == 0xFF:
                rep.erased_skipped += 1
                continue
            if in_b and in_t and vb == 0xFF and vt == 0xFF:
                rep.erased_skipped += 1
                continue
        if in_b and in_t:
            if vb == vt:
                rep.identical_bytes += 1
            else:
                rep.changed_bytes += 1
                raw_diffs.append((a, "changed"))
        elif in_b:
            rep.only_in_base += 1
            raw_diffs.append((a, "removed"))
        else:
            rep.only_in_target += 1
            raw_diffs.append((a, "added"))

    if not raw_diffs:
        return rep

    gap = max(0, int(merge_gap))
    cur_s, cur_e, cur_k = raw_diffs[0][0], raw_diffs[0][0] + 1, raw_diffs[0][1]
    for a, k in raw_diffs[1:]:
        if k == cur_k and a <= cur_e + gap:
            cur_e = a + 1
        else:
            if len(rep.regions) < max_regions:
                rep.regions.append(DiffRegion(cur_s, cur_e, cur_k, _fmt_preview(mb, cur_s, cur_e), _fmt_preview(mt, cur_s, cur_e)))
            cur_s, cur_e, cur_k = a, a + 1, k
    if len(rep.regions) < max_regions:
        rep.regions.append(DiffRegion(cur_s, cur_e, cur_k, _fmt_preview(mb, cur_s, cur_e), _fmt_preview(mt, cur_s, cur_e)))
    return rep


def diff_firmware_files(
    base_source: Union[str, Path, bytes, bytearray],
    target_source: Union[str, Path, bytes, bytearray],
    *,
    ignore_erased: bool = True,
    merge_gap: int = 4,
    max_regions: int = 2000,
) -> BinaryDiffReport:
    """Загружает два `.hex`/`.bin` файла (или `bytes`) и выполняет побайтовый diff."""
    b_lbl = Path(base_source).name if isinstance(base_source, (str, Path)) else "base_bytes"
    t_lbl = Path(target_source).name if isinstance(target_source, (str, Path)) else "target_bytes"
    return diff_firmware_images(
        load_firmware_image(base_source),
        load_firmware_image(target_source),
        base_label=b_lbl,
        target_label=t_lbl,
        ignore_erased=ignore_erased,
        merge_gap=merge_gap,
        max_regions=max_regions,
    )


# --- Функциональный diff и «вычитание пустого скетча» ---

@dataclass(frozen=True)
class FunctionFingerprint:
    name: str
    address: int
    address_hex: str
    insn_count: int
    digest: str
    tokens: Tuple[str, ...]


@dataclass(frozen=True)
class FunctionDiffEntry:
    address: int
    address_hex: str
    name: str
    insn_count: int
    status: str  # "base_exact" | "modified" | "user_code"
    matched_base_name: str = ""
    matched_base_addr: str = ""
    similarity: float = 0.0


@dataclass
class FunctionDiffReport:
    base_label: str
    target_label: str
    base_total: int = 0
    target_total: int = 0
    exact_matches: int = 0
    modified_matches: int = 0
    user_unique: int = 0
    entries: List[FunctionDiffEntry] = field(default_factory=list)

    @property
    def base_share_pct(self) -> float:
        if self.target_total == 0:
            return 0.0
        return round((self.exact_matches / self.target_total) * 100.0, 1)

    def format_summary(self) -> str:
        return (
            f"Сравнение функций: {self.target_label} vs база {self.base_label}\n"
            f"Всего в целевой: {self.target_total} (в базе: {self.base_total}) | "
            f"совпадают с базой: {self.exact_matches} ({self.base_share_pct:.1f}%), "
            f"изменены: {self.modified_matches}, уникальный код: {self.user_unique}"
        )


def _norm_asm_insn(mnem: str, ops_raw: str, *, sram_start: int = 0x0100) -> str:
    m = mnem.lower()
    if not ops_raw:
        return m
    ops = [p.strip().lower() for p in ops_raw.split(",") if p.strip()]
    if m in _CALL_JUMP_MNEMS and ops:
        return f"{m} <ADDR>"
    if m.startswith("br") and m != "break" and ops:
        return f"{m} <BR>"
    if m in _MEM_DIRECT_MNEMS and len(ops) == 2:
        def _rep_mem(tok: str) -> str:
            if _HEX_RE.fullmatch(tok):
                iv = int(tok, 16)
                return "<RAM>" if iv >= sram_start else f"0x{iv:04x}"
            return "<RAM>" if not re.fullmatch(r"r\d+", tok) else tok
        return f"{m} {_rep_mem(ops[0])},{_rep_mem(ops[1])}"
    norm_ops: List[str] = []
    for o in ops:
        if _REL_RE.fullmatch(o):
            norm_ops.append("<REL>")
        elif _HEX_RE.fullmatch(o):
            norm_ops.append(f"0x{int(o, 16):x}")
        else:
            norm_ops.append(re.sub(r"\s+", "", o))
    return f"{m} {','.join(norm_ops)}"


def fingerprint_asm_functions(
    raw_asm: str,
    *,
    known_names: Optional[Dict[str, str]] = None,
    sram_start: int = 0x0100,
) -> List[FunctionFingerprint]:
    """Извлекает позиционно-независимые отпечатки всех функций из ASM-листинга."""
    known = known_names or {}
    funcs: List[Tuple[str, int, str, List[str]]] = []
    cur_name = ""
    cur_addr = -1
    cur_addr_hex = ""
    cur_toks: List[str] = []
    pending_top = ""

    def _flush() -> None:
        nonlocal cur_name, cur_addr, cur_addr_hex, cur_toks
        if cur_name and cur_addr >= 0 and cur_toks:
            funcs.append((cur_name, cur_addr, cur_addr_hex, cur_toks))
        cur_name = ""
        cur_addr = -1
        cur_addr_hex = ""
        cur_toks = []

    for raw_line in (raw_asm or "").splitlines():
        s = raw_line.strip()
        if not s:
            continue
        ml = _LABEL_RE.match(raw_line)
        if ml:
            lbl = ml.group(1)
            is_top = (
                lbl in known
                or lbl.startswith(("sub_", "ISR_", "__vector_", "__bad_interrupt"))
                or lbl in ("reset_handler", "main", "setup", "loop")
            )
            if is_top:
                _flush()
                pending_top = lbl
            continue
        if s.startswith(";"):
            continue
        code_part, _, comment_part = raw_line.partition(";")
        ma = _ADDR_RE.search(";" + comment_part) if comment_part else None
        if not ma:
            continue
        addr_int = int(ma.group(1), 16)
        _, addr_hex = normalize_address(addr_int)
        if pending_top:
            cur_name = pending_top
            cur_addr = addr_int
            cur_addr_hex = addr_hex
            pending_top = ""
        if not cur_name:
            continue
        mi = _INSN_RE.match(code_part)
        if not mi:
            continue
        mnem = mi.group(1).lower()
        if mnem.startswith("."):
            continue
        ops_raw = (mi.group(2) or "").strip()
        cur_toks.append(_norm_asm_insn(mnem, ops_raw, sram_start=sram_start))
    _flush()

    out: List[FunctionFingerprint] = []
    for name, addr, ah, toks in funcs:
        digest = hashlib.sha256("\n".join(toks).encode("ascii", errors="replace")).hexdigest()[:20]
        out.append(FunctionFingerprint(name, addr, ah, len(toks), digest, tuple(toks)))
    return out


def _bigrams(toks: Sequence[str]) -> Counter[Tuple[str, str]]:
    if len(toks) < 2:
        return Counter({(toks[0], ""): 1}) if toks else Counter()
    return Counter((toks[i], toks[i + 1]) for i in range(len(toks) - 1))


def _jaccard(a: Counter[Tuple[str, str]], b: Counter[Tuple[str, str]]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    inter = sum((a & b).values())
    union = sum((a | b).values())
    return inter / union if union else 0.0


def diff_disasm_functions(
    base_asm: str,
    target_asm: str,
    *,
    base_label: str = "empty_sketch",
    target_label: str = "target",
    base_db: Optional[AnalysisDB] = None,
    target_db: Optional[AnalysisDB] = None,
    near_threshold: float = 0.80,
    min_near_insns: int = 5,
    sram_start: int = 0x0100,
) -> FunctionDiffReport:
    """Сравнивает функции двух ASM-листингов («вычитание пустого скетча»)."""
    b_known = {fn.original_name: fn.address_hex for fn in base_db.functions.values()} if base_db else None
    t_known = {fn.original_name: fn.address_hex for fn in target_db.functions.values()} if target_db else None

    base_fps = fingerprint_asm_functions(base_asm, known_names=b_known, sram_start=sram_start)
    targ_fps = fingerprint_asm_functions(target_asm, known_names=t_known, sram_start=sram_start)

    def _eff_name(db: Optional[AnalysisDB], fp: FunctionFingerprint) -> str:
        if db is None:
            return fp.name
        rn = db.resolve_function_name(fp.address_hex)
        return str(rn.get("name") or fp.name) if isinstance(rn, dict) else fp.name

    by_digest: Dict[str, List[FunctionFingerprint]] = defaultdict(list)
    base_bg: List[Tuple[FunctionFingerprint, Counter[Tuple[str, str]]]] = []
    for bf in base_fps:
        by_digest[bf.digest].append(bf)
        if bf.insn_count >= min_near_insns:
            base_bg.append((bf, _bigrams(bf.tokens)))

    rep = FunctionDiffReport(
        base_label=base_label,
        target_label=target_label,
        base_total=len(base_fps),
        target_total=len(targ_fps),
    )

    for tf in targ_fps:
        t_eff = _eff_name(target_db, tf)
        exact = by_digest.get(tf.digest)
        if exact:
            # Предпочитаем совпадение с осмысленным именем (не sub_XXXX)
            chosen = next((c for c in exact if not _eff_name(base_db, c).startswith("sub_")), exact[0])
            b_eff = _eff_name(base_db, chosen)
            rep.entries.append(FunctionDiffEntry(
                tf.address, tf.address_hex, t_eff, tf.insn_count,
                status="base_exact", matched_base_name=b_eff, matched_base_addr=chosen.address_hex, similarity=1.0,
            ))
            rep.exact_matches += 1
            continue

        best_sim = 0.0
        best_bf: Optional[FunctionFingerprint] = None
        if tf.insn_count >= min_near_insns and base_bg:
            tbg = _bigrams(tf.tokens)
            for bf, bbg in base_bg:
                # Быстрый отсев по длине (различие > 2x не даст Jaccard >= 0.8)
                ratio = min(tf.insn_count, bf.insn_count) / max(tf.insn_count, bf.insn_count)
                if ratio < near_threshold * 0.7:
                    continue
                sim = _jaccard(tbg, bbg)
                if sim > best_sim:
                    best_sim = sim
                    best_bf = bf

        if best_bf is not None and best_sim >= near_threshold:
            b_eff = _eff_name(base_db, best_bf)
            rep.entries.append(FunctionDiffEntry(
                tf.address, tf.address_hex, t_eff, tf.insn_count,
                status="modified", matched_base_name=b_eff, matched_base_addr=best_bf.address_hex, similarity=round(best_sim, 3),
            ))
            rep.modified_matches += 1
        else:
            rep.entries.append(FunctionDiffEntry(
                tf.address, tf.address_hex, t_eff, tf.insn_count,
                status="user_code", similarity=round(best_sim, 3),
            ))
            rep.user_unique += 1

    return rep


def apply_subtraction_to_db(
    db: AnalysisDB,
    report: FunctionDiffReport,
    *,
    propagate_names: bool = True,
) -> Dict[str, int]:
    """
    Помечает функции в `AnalysisDB` (слой `'auto'`) по результатам вычитания
    базового скетча. Если у совпавшей функции в базе есть осмысленное имя
    (не `sub_*`), опционально переносит его в слой `'auto'`.
    """
    counts = {"base_exact": 0, "modified": 0, "user_code": 0, "renamed": 0}
    with db.transaction(f"Вычитание базовой прошивки ({report.base_label})", layer="auto"):
        for ent in report.entries:
            fn = db.functions.get(ent.address_hex)
            existing_tags = list(fn.tags) if fn else []
            if ent.status == "base_exact":
                new_tags = list(dict.fromkeys([*existing_tags, "base_sketch", "library"]))
                note = f"[DIFF] Идентична {ent.matched_base_name} ({ent.matched_base_addr}) из базы {report.base_label}."
                counts["base_exact"] += 1
                if (
                    propagate_names
                    and ent.matched_base_name
                    and not ent.matched_base_name.startswith(("sub_", "ISR_", "__vector_"))
                    and ent.matched_base_name not in ("reset_handler", "main")
                    and ent.name.startswith("sub_")
                ):
                    try:
                        db.set_function_name(
                            ent.address_hex,
                            ent.matched_base_name,
                            layer="auto",
                            author="firmware_diff",
                            rationale=f"точное совпадение с {report.base_label} ({ent.matched_base_addr})",
                            confidence=0.92,
                        )
                        counts["renamed"] += 1
                    except ValueError:
                        pass
            elif ent.status == "modified":
                new_tags = list(dict.fromkeys([*existing_tags, "modified"]))
                note = f"[DIFF] Похожа ({int(ent.similarity * 100)}%) на {ent.matched_base_name} ({ent.matched_base_addr}) из {report.base_label}."
                counts["modified"] += 1
            else:
                new_tags = list(dict.fromkeys([*existing_tags, "user_code"]))
                note = f"[DIFF] Уникальная функция (отсутствует в базе {report.base_label})."
                counts["user_code"] += 1

            try:
                prev_sum = ""
                if fn and "auto" in fn.summary_layers:
                    prev_sum = fn.summary_layers["auto"].value
                merged_sum = note if not prev_sum else (prev_sum if note in prev_sum else f"{note}\n{prev_sum}")
                db.set_function_summary(ent.address_hex, merged_sum, tags=new_tags, layer="auto", author="firmware_diff")
            except ValueError:
                pass
    return counts
