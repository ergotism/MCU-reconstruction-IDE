"""
Импорт результатов анализа Rizin / `rz-ghidra` (`aflj`, `afvj`, `axj`, `pdg`)
в `AnalysisDB` (Stage 6D, без Qt, работает с любым словарём вывода Rizin).

Все изменения записываются одной транзакцией в слой `"imported"` (по умолчанию),
поэтому никогда не затирают ручные правки `"user"` и откатываются одним `Undo`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from core.analysis.analysis_db import (
    AnalysisDB,
    AnnotationLayer,
    FunctionRecord,
    normalize_address,
)
from core.analysis.symbol_importer import sanitize_symbol_name

_AUTO_RZ_PREFIX_RE = re.compile(r"^(?:fcn|sub|loc|unk|data|obj|reloc)\.[0-9a-fA-F]+$")
_RZ_NAME_PREFIXES = ("sym.imp.", "sym.", "dbg.", "reloc.", "fcn.", "loc.")
_PROTO_PREFIX_RE = re.compile(r"\b(?:sym\.imp\.|sym\.|dbg\.)")
_XREF_KIND_MAP = {
    "CALL": "call",
    "CODE": "jump",
    "JMP": "jump",
    "CJMP": "jump",
    "DATA": "data",
    "STRN": "string",
    "STRING": "string",
    "READ": "read",
    "WRITE": "write",
}


@dataclass
class RizinImportReport:
    """Сводка импорта данных Rizin (`aflj`/`afvj`/`axj`/`pdg`) в `AnalysisDB`."""

    source: str = "rizin"
    layer: str = "imported"
    functions_registered: int = 0
    functions_renamed: int = 0
    prototypes_added: int = 0
    vars_added: int = 0
    xrefs_added: int = 0
    decompiled_count: int = 0
    shadowed_by_user: int = 0
    skipped: int = 0
    warnings: List[str] = field(default_factory=list)

    def format_summary(self) -> str:
        lines = [
            f"Импорт анализа Rizin ({self.source}) — слой: {self.layer}",
            f"Функций добавлено: {self.functions_registered} | переименовано: {self.functions_renamed} | прототипов: {self.prototypes_added}",
            f"Локальных переменных/аргументов (afvj): {self.vars_added} | Xrefs (axj): {self.xrefs_added}",
            f"Декомпилировано функций (pdg): {self.decompiled_count} | перекрыто слоем [user]: {self.shadowed_by_user}",
        ]
        if self.warnings:
            lines.append("Предупреждения: " + "; ".join(self.warnings[:5]))
        return "\n".join(lines)


def _clean_rz_func_name(raw_name: str) -> Tuple[Optional[str], bool]:
    """
    Возвращает `(clean_ident, is_meaningful)`.
    Имена вида `fcn.00000100` считаются автогенерированными (`is_meaningful=False`).
    """
    s = (raw_name or "").strip()
    if not s:
        return None, False
    if _AUTO_RZ_PREFIX_RE.match(s):
        return sanitize_symbol_name(s.replace(".", "_"), "sub"), False
    for pref in _RZ_NAME_PREFIXES:
        if s.startswith(pref):
            s = s[len(pref) :]
            break
    if s.startswith(("sub_", "fcn_")) and re.fullmatch(r"(?:sub|fcn)_[0-9a-fA-F]+", s):
        return sanitize_symbol_name(s, "sub"), False
    clean = sanitize_symbol_name(s, "fn")
    return clean, bool(clean)


def _clean_rz_signature(sig: str) -> str:
    s = _PROTO_PREFIX_RE.sub("", (sig or "").strip())
    s = re.sub(r"\s+", " ", s)
    s = s.replace(" (", "(")
    if s.endswith(";"):
        s = s[:-1].strip()
    return s


def _iter_afvj_vars(raw_vars: Any) -> List[Tuple[str, str, str, str]]:
    """
    Приводит вывод `afvj` (как Rizin 0.5–0.9 `list[dict]`, так и Rizin/r2 `dict[str, list]`)
    к списку `(name, var_type, storage_key, role)`.
    """
    out: List[Tuple[str, str, str, str]] = []
    if isinstance(raw_vars, dict):
        for kind_key in ("reg", "sp", "bp"):
            items = raw_vars.get(kind_key)
            if not isinstance(items, list):
                continue
            for idx, it in enumerate(items):
                if not isinstance(it, dict):
                    continue
                vname = str(it.get("name") or "").strip()
                vtype = str(it.get("type") or "int").strip()
                ref = it.get("ref")
                if isinstance(ref, dict):
                    base = str(ref.get("base") or kind_key)
                    delta = ref.get("offset")
                    slot = f"{base}{delta:+d}" if isinstance(delta, int) else f"{base}_{idx}"
                elif isinstance(ref, str) and ref:
                    slot = ref
                else:
                    slot = f"{kind_key}_{idx}"
                role = "arg" if (it.get("arg") or vname.startswith("arg")) else "local"
                if vname:
                    out.append((vname, vtype, slot, role))
    elif isinstance(raw_vars, list):
        for idx, it in enumerate(raw_vars):
            if not isinstance(it, dict):
                continue
            vname = str(it.get("name") or "").strip()
            vtype = str(it.get("type") or "int").strip()
            storage = it.get("storage")
            if isinstance(storage, dict):
                st_type = str(storage.get("type") or "var")
                if "reg" in storage:
                    slot = str(storage["reg"])
                elif "stack" in storage:
                    slot = f"stack{int(storage['stack']):+d}"
                else:
                    slot = f"{st_type}_{idx}"
            elif isinstance(storage, str) and storage:
                slot = storage
            else:
                slot = f"var_{idx}"
            role = "arg" if (it.get("arg") or str(it.get("kind") or "") == "arg") else "local"
            if vname:
                out.append((vname, vtype, slot, role))
    return out


def apply_rizin_analysis(
    db: AnalysisDB,
    analysis_result: Dict[str, Any],
    *,
    layer: AnnotationLayer = "imported",
    source_name: str = "rizin",
    replace_layer: bool = False,
    merge_xrefs: bool = True,
) -> RizinImportReport:
    """
    Применяет словарь `RizinBackend.analyze_firmware(...)` к `AnalysisDB`
    одной транзакцией в указанный слой (`"imported"` по умолчанию).
    """
    rep = RizinImportReport(source=source_name, layer=layer)
    if not isinstance(analysis_result, dict):
        raise ValueError("Некорректный результат анализа Rizin (ожидается dict).")
    if analysis_result.get("success") is False:
        raise ValueError(str(analysis_result.get("error") or "Анализ Rizin завершился ошибкой."))

    for w in analysis_result.get("warnings") or ():
        rep.warnings.append(str(w))

    functions = analysis_result.get("functions") or []
    vars_map = analysis_result.get("vars") or {}
    xrefs_raw = analysis_result.get("xrefs") or []
    decompiled = analysis_result.get("decompiled") or {}

    addr_to_fn_name: Dict[int, str] = {}
    # Диапазоны `(start, end, orig_name, addr_hex)` для сопоставления PC инструкции -> функция-владелец
    fn_ranges: List[Tuple[int, int, str, str]] = []
    for item in functions:
        if not isinstance(item, dict) or "offset" not in item:
            continue
        try:
            fa = int(item["offset"])
            _, ah_tmp = normalize_address(fa)
        except Exception:
            continue
        rn = str(item.get("name") or "")
        cn, _ = _clean_rz_func_name(rn)
        on = cn or f"sub_{fa:04x}"
        lo = int(item.get("minbound") if item.get("minbound") is not None else fa)
        sz_tmp = int(item.get("realsz") or item.get("size") or 0)
        hi = int(item.get("maxbound") if item.get("maxbound") is not None else (fa + max(1, sz_tmp)))
        if hi <= lo:
            hi = lo + max(1, sz_tmp)
        fn_ranges.append((lo, hi, on, ah_tmp))
    fn_ranges.sort(key=lambda r: (r[0], r[1] - r[0]))

    def _find_owner(pc: int) -> Tuple[str, str]:
        for lo, hi, on, ah_tmp in fn_ranges:
            if lo <= pc < hi:
                return on, ah_tmp
        return "", ""

    with db.transaction(f"Импорт анализа Rizin ({source_name})", layer=layer):
        if replace_layer:
            db.clear_layer(layer)

        # 1) Функции (`aflj`)
        for item in functions:
            if not isinstance(item, dict) or "offset" not in item:
                continue
            try:
                faddr = int(item["offset"])
                _, ah = normalize_address(faddr)
            except Exception:
                rep.skipped += 1
                continue
            raw_name = str(item.get("name") or "")
            clean_name, meaningful = _clean_rz_func_name(raw_name)
            orig_name = clean_name or f"sub_{faddr:04x}"
            addr_to_fn_name[faddr] = orig_name

            fsize = int(item.get("realsz") or item.get("size") or 0) or None
            callers: List[str] = []
            callees: List[str] = []
            for cr in item.get("callrefs") or ():
                if isinstance(cr, dict) and str(cr.get("type", "")).upper() in ("CALL", "C", ""):
                    tgt = cr.get("to", cr.get("addr"))
                    if tgt is None:
                        continue
                    try:
                        callees.append(normalize_address(int(tgt))[1])
                    except Exception:
                        pass
            for xr in item.get("codexrefs") or ():
                if isinstance(xr, dict) and str(xr.get("type", "")).upper() in ("CALL", "C", ""):
                    src = xr.get("from", xr.get("addr"))
                    if src is None:
                        continue
                    try:
                        src_i = int(src)
                        _, owner_ah = _find_owner(src_i)
                        callers.append(owner_ah or normalize_address(src_i)[1])
                    except Exception:
                        pass

            existing_fn = db.functions.get(ah)
            if existing_fn is None:
                db._mutate(
                    "functions",
                    ah,
                    FunctionRecord(
                        address=faddr,
                        address_hex=ah,
                        original_name=orig_name,
                        size=fsize,
                        callers=sorted(set(callers)),
                        callees=sorted(set(callees)),
                        is_entry=(orig_name in ("main", "entry0", "reset_handler", "setup", "loop") or orig_name.startswith(("ISR_", "__vector_"))),
                    ),
                    f"Register Rizin function {orig_name}",
                    layer,
                )
                rep.functions_registered += 1
            elif fsize or callers or callees:
                upd = existing_fn.model_copy(deep=True)
                if fsize and not upd.size:
                    upd.size = fsize
                if callers:
                    upd.callers = sorted(set(upd.callers) | set(callers))
                if callees:
                    upd.callees = sorted(set(upd.callees) | set(callees))
                if upd != existing_fn:
                    db._mutate("functions", ah, upd, f"Update Rizin metadata {ah}", layer)

            if meaningful and clean_name:
                try:
                    res = db.set_function_name(
                        ah,
                        clean_name,
                        layer=layer,
                        author="rizin",
                        rationale=f"Rizin aflj (оригинал: {raw_name})",
                        confidence=0.85,
                    )
                    rep.functions_renamed += 1
                    if res.get("shadowed_by") == "user":
                        rep.shadowed_by_user += 1
                except ValueError:
                    rep.skipped += 1

            sig = _clean_rz_signature(str(item.get("signature") or ""))
            nargs = item.get("nargs")
            nlocals = item.get("nlocals")
            info_parts: List[str] = []
            if fsize:
                info_parts.append(f"размер {fsize} Б")
            if isinstance(nargs, int):
                info_parts.append(f"арг={nargs}")
            if isinstance(nlocals, int):
                info_parts.append(f"лок={nlocals}")
            summary_txt = f"[RIZIN] {', '.join(info_parts)}" if info_parts else ""
            if sig or summary_txt:
                try:
                    db.set_function_summary(
                        ah,
                        summary_txt,
                        prototype=sig,
                        layer=layer,
                        author="rizin",
                    )
                    if sig:
                        rep.prototypes_added += 1
                except ValueError:
                    pass

        # 2) Локальные переменные и аргументы (`afvj`)
        for raw_addr, rv in vars_map.items():
            try:
                faddr = int(raw_addr, 0) if isinstance(raw_addr, str) else int(raw_addr)
                _, ah = normalize_address(faddr)
            except Exception:
                continue
            for vname, vtype, slot, role in _iter_afvj_vars(rv):
                clean_v = sanitize_symbol_name(vname, "var")
                if not clean_v:
                    rep.skipped += 1
                    continue
                try:
                    db.set_variable_name(
                        slot,
                        clean_v,
                        scope=ah,
                        kind="variable",
                        var_type=vtype[:64],
                        layer=layer,
                        author="rizin",
                        rationale=f"Rizin afvj ({role}, {slot})",
                        confidence=0.8,
                    )
                    rep.vars_added += 1
                except ValueError:
                    rep.skipped += 1

        # 3) Отметка декомпилированных функций (`pdg`)
        for raw_addr, code in decompiled.items():
            if not str(code or "").strip():
                continue
            try:
                faddr = int(raw_addr, 0) if isinstance(raw_addr, str) else int(raw_addr)
                _, ah = normalize_address(faddr)
                db.set_comment(ah, "Декомпилировано через Rizin / rz-ghidra (pdg)", kind="pre", layer=layer, author="rizin", verbosity="verbose")
                rep.decompiled_count += 1
            except Exception:
                pass

    # 4) Xrefs (`axj`) — объединяем без дубликатов
    if xrefs_raw:
        merged: Dict[str, List[Dict[str, Any]]] = {}
        seen: set[Tuple[str, str, str]] = set()
        if merge_xrefs:
            for tk, items in db.xrefs.items():
                merged[tk] = list(items)
                for it in items:
                    seen.add((tk, str(it.get("from_addr", "")), str(it.get("kind", ""))))

        for xr in xrefs_raw:
            if not isinstance(xr, dict):
                continue
            frm = xr.get("from", xr.get("addr"))
            to = xr.get("to", xr.get("ref"))
            if frm is None or to is None:
                continue
            try:
                _, frm_hex = normalize_address(int(frm))
                _, to_hex = normalize_address(int(to))
            except Exception:
                continue
            raw_kind = str(xr.get("type") or xr.get("kind") or "DATA").strip().upper()
            kind = _XREF_KIND_MAP.get(raw_kind, raw_kind.lower())
            key = (to_hex, frm_hex, kind)
            if key in seen:
                continue
            seen.add(key)
            raw_fn = str(xr.get("fcn_name") or "")
            fn_clean, _ = _clean_rz_func_name(raw_fn)
            owner_name, _ = _find_owner(int(frm))
            merged.setdefault(to_hex, []).append({
                "from_addr": frm_hex,
                "kind": kind,
                "from_func": fn_clean or raw_fn or addr_to_fn_name.get(int(frm), "") or owner_name,
            })
            rep.xrefs_added += 1
        db.set_xrefs(merged)

    return rep


def build_decompiled_bundle(analysis_result: Dict[str, Any], db: Optional[AnalysisDB] = None) -> str:
    """Объединяет все `pdg`-фрагменты из `analyze_firmware` в один C-текст."""
    decompiled = analysis_result.get("decompiled") or {}
    if not decompiled:
        return ""
    blocks: List[str] = [
        f"// === Декомпиляция Rizin / rz-ghidra ({len(decompiled)} функций) ===",
        "",
    ]
    items: List[Tuple[int, str]] = []
    for k, v in decompiled.items():
        if str(v or "").strip():
            try:
                items.append((int(k, 0) if isinstance(k, str) else int(k), str(v).strip()))
            except Exception:
                pass
    items.sort(key=lambda pair: pair[0])
    for addr, code in items:
        _, ah = normalize_address(addr)
        title = ah
        if db is not None:
            rn = db.resolve_function_name(ah)
            if isinstance(rn, dict) and rn.get("name"):
                title = f"{rn['name']} ({ah})"
        blocks.append(f"// --- {title} ---")
        blocks.append(code)
        blocks.append("")
    return "\n".join(blocks)
