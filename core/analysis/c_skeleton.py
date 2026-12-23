"""
Офлайн-генератор стартового C/C++-скелета из AnalysisDB (без AI).

Создаёт аккуратную заготовку: директивы включения, объявления обнаруженных
глобальных SRAM-переменных (с типами и volatile), прототипы функций,
обработчики `ISR(...)` и комментарии из `AnalysisDB` (сводки и Xrefs).
"""

from __future__ import annotations

import re
from typing import List, Optional

from core.analysis.analysis_db import AnalysisDB
from core.mcu_profiles import get_mcu_profile

# Machine-readable warning carried into saved/generated sources so the GUI can
# distinguish a compilable analysis scaffold from reconstructed firmware.
SKELETON_STATUS_MARKER = "// RECONSTRUCTION_STATUS: ANALYSIS_SKELETON_NONFUNCTIONAL"


def is_analysis_skeleton_source(source: str) -> bool:
    """Return True only for sources emitted by this non-functional skeleton generator."""
    return SKELETON_STATUS_MARKER in str(source or "")


_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# Ключевые слова и альтернативные токены C/C++, которые нельзя использовать как имена.
_RESERVED_IDENTS = frozenset("""
alignas alignof and and_eq asm auto bitand bitor bool break case catch char class compl const
constexpr const_cast continue decltype default delete do double dynamic_cast else enum explicit
export extern false float for friend goto if inline int long mutable namespace new noexcept not
not_eq nullptr operator or or_eq private protected public register reinterpret_cast restrict
return short signed sizeof static static_assert static_cast struct switch template this
thread_local throw true try typedef typeid typename union unsigned using virtual void volatile
wchar_t while xor xor_eq
""".split())
_PROTO_RE = re.compile(
    r"^(?:static\s+)?(?P<ret>[A-Za-z_][A-Za-z0-9_\s\*]*?[\s\*])"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\((?P<params>[^;{}]*)\)\s*;?$"
)


def _safe_c_ident(name: str, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", (name or "").strip())
    if not cleaned or cleaned[0].isdigit() or cleaned in _RESERVED_IDENTS:
        return fallback
    return cleaned if _SAFE_IDENT_RE.match(cleaned) else fallback


def _unique_ident(name: str, suffix: str, used: set[str]) -> str:
    """Возвращает `name`, а при конфликте — `name_<suffix>[_N]`, и резервирует его."""
    candidate = name
    if candidate in used:
        candidate = f"{name}_{suffix}"
    number = 2
    while candidate in used:
        candidate = f"{name}_{suffix}_{number}"
        number += 1
    used.add(candidate)
    return candidate


def _resolve_signature_parts(db: AnalysisDB, addr_hex: str, cname: str) -> tuple[str, str, bool]:
    """Возвращает `(ret_type, params_str, is_auto_or_custom)` для генерации объявления."""
    if cname == "main":
        return "int", "void", True
    # Не даём неразбираемой импортированной сигнатуре декомпилятора (например,
    # `fcn.000000e0()`) скрыть пригодный прототип, выведенный офлайн-анализатором.
    # Сохраняем приоритет слоёв и продолжаем поиск, пока не найдём корректную C-сигнатуру.
    fn = db.functions.get(addr_hex)
    if fn:
        for layer in ("user", "imported", "ai", "auto"):
            layer_value = fn.prototype_layers.get(layer)
            raw_p = str(getattr(layer_value, "value", "") or "").strip()
            if not raw_p:
                continue
            m = _PROTO_RE.match(raw_p)
            if not m:
                continue
            ret = " ".join(m.group("ret").split())
            params = " ".join(m.group("params").split()) or "void"
            if ret and "\n" not in raw_p:
                return ret, params, True
    return "void", "void", False


def generate_c_skeleton(
    db: AnalysisDB,
    *,
    mcu_type: Optional[str] = None,
    f_cpu: Optional[int] = None,
    board_id: Optional[str] = None,
) -> str:
    """Генерирует компилируемую заготовку C/C++ на основе текущей базы AnalysisDB."""
    mcu = (mcu_type or db.mcu_type or "atmega328p").lower()
    prof = get_mcu_profile(mcu) or {}
    arch = str(prof.get("architecture") or db.architecture or "avr").lower()
    freq = int(f_cpu or prof.get("f_cpu") or 16_000_000)

    lines: List[str] = [
        "/*",
        " * Черновой C/C++-скелет, сформированный статическим анализом (без AI).",
        f" * MCU: {prof.get('name', mcu)} ({mcu}), arch={arch}, F_CPU={freq} Гц",
    ]
    if board_id:
        lines.append(f" * Плата: {board_id}")
    lines.extend([
        " * Используйте как отправную точку для ручной реконструкции логики.",
        f" {SKELETON_STATUS_MARKER}",
        " */",
        "",
    ])

    resolved_types = db.list_resolved_types()
    struct_types = [t for t in resolved_types if "PROGMEM" not in str(t.get("definition") or "")]
    progmem_types = [t for t in resolved_types if "PROGMEM" in str(t.get("definition") or "")]
    uses_progmem = bool(progmem_types)

    if arch == "avr":
        lines.extend([
            "#include <stddef.h>",
            "#include <stdint.h>",
            "#include <stdbool.h>",
            "#include <avr/io.h>",
            "#include <avr/interrupt.h>",
        ])
        if uses_progmem:
            lines.append("#include <avr/pgmspace.h>")
        lines.append("")
    else:
        lines.extend([
            "#include <stddef.h>",
            "#include <stdint.h>",
            "#include <stdbool.h>",
            "",
        ])

    if struct_types:
        lines.append("// --- Пользовательские и обнаруженные типы/структуры ---")
        for dt in struct_types:
            rat = str(dt.get("rationale") or "").strip()
            note = f" — {rat}" if rat else ""
            lines.append(f"// {dt['name']} [{dt['layer']}]{note}")
            lines.append(str(dt["definition"]).strip())
            lines.append("")

    if progmem_types:
        lines.append("// --- Константные таблицы во Flash (PROGMEM) ---")
        for dt in progmem_types:
            rat = str(dt.get("rationale") or "").strip()
            note = f" — {rat}" if rat else ""
            lines.append(f"// {dt['name']} [{dt['layer']}]{note}")
            lines.append(str(dt["definition"]).strip())
        lines.append("")

    # Глобальные переменные
    globals_list = []
    for sym in db.list_resolved_symbols():
        if sym.get("kind") in ("global", "variable") and not sym.get("scope"):
            addr = str(sym.get("address") or "")
            if addr.startswith("0x"):
                globals_list.append(sym)
    globals_list.sort(key=lambda s: int(str(s["address"]), 16))

    funcs = sorted(db.functions.values(), key=lambda f: f.address)
    regular_funcs = []
    isr_funcs = []
    for fn in funcs:
        if fn.original_name == "__bad_interrupt":  # обработчик по умолчанию добавляет сам crt
            continue
        rn = db.resolve_function_name(fn.address_hex)
        eff = str(rn["name"] or fn.original_name)
        if fn.original_name.startswith(("ISR_", "__vector_")) and arch == "avr":
            isr_funcs.append((fn, eff, rn["layer"]))
        else:
            regular_funcs.append((fn, eff, rn["layer"]))

    # Идентификаторы должны быть уникальны даже при одинаковых пользовательских именах.
    used_idents: set[str] = {"main"}
    fn_idents: dict[str, str] = {}
    main_taken = False
    for fn, eff, _layer in regular_funcs:
        cname = _safe_c_ident(eff, f"sub_{fn.address:04x}")
        if cname == "main" and not main_taken:
            main_taken = True
        else:
            cname = _unique_ident(cname, f"{fn.address:04x}", used_idents)
        fn_idents[fn.address_hex] = cname

    if globals_list:
        lines.append("// --- Глобальные переменные (SRAM) ---")
        for g in globals_list:
            gname = _unique_ident(
                _safe_c_ident(str(g.get("name") or ""), f"g_{str(g['address'])[2:].lower()}"),
                str(g["address"])[2:].lower(),
                used_idents,
            )
            vtype = str(g.get("var_type") or "uint8_t").strip() or "uint8_t"
            layer = str(g.get("layer") or "original")
            xrefs = db.get_xrefs(str(g["address"]))
            xr_note = f" | xrefs: {len(xrefs)}" if xrefs else ""
            m_arr = re.fullmatch(r"(.+?)\s*(\[\d+\])", vtype)
            decl = f"{m_arr.group(1)} {gname}{m_arr.group(2)}" if m_arr else f"{vtype} {gname}"
            lines.append(f"{decl};  // {g['address']} [{layer}]{xr_note}")
        lines.append("")

    # Функции и прерывания
    if regular_funcs:
        lines.append("// --- Прототипы функций ---")
        for fn, _eff, _layer in regular_funcs:
            cname = fn_idents[fn.address_hex]
            ret, params, _custom = _resolve_signature_parts(db, fn.address_hex, cname)
            if cname == "main":
                lines.append("int main(void);")
            else:
                lines.append(f"static {ret} {cname}({params});  // {fn.address_hex} (orig: {fn.original_name})")
        lines.append("")

    for fn, eff, layer in isr_funcs:
        vec_raw = fn.original_name[4:] if fn.original_name.startswith("ISR_") else fn.original_name
        vec_macro = vec_raw if (vec_raw.endswith("_vect") or vec_raw.startswith("__vector_")) else f"{vec_raw}_vect"
        lines.append(f"// {fn.address_hex} ({fn.original_name}) [{layer}]")
        lines.extend([
            f"ISR({vec_macro}) {{",
            "    // TODO: перенести логику обработчика прерывания из ASM",
            "}",
            "",
        ])

    for fn, _eff, layer in regular_funcs:
        cname = fn_idents[fn.address_hex]
        ret, params, _custom = _resolve_signature_parts(db, fn.address_hex, cname)
        xrefs = db.get_xrefs(fn.address_hex)
        lines.append(f"// {fn.address_hex} (orig: {fn.original_name}) [{layer}] | xrefs: {len(xrefs)}")
        summary_txt = ""
        for lyr in ("user", "imported", "ai", "auto"):
            lv = fn.summary_layers.get(lyr)
            if lv and lv.value.strip():
                summary_txt = lv.value
                break
        for sl in summary_txt.splitlines():
            if sl.strip():
                lines.append(f"//   {sl.strip()}")
        if cname == "main":
            lines.extend([
                "int main(void) {",
                "    // TODO: инициализация и основной цикл",
                "    for (;;) {}",
                "}",
                "",
            ])
        else:
            body_lines = [
                f"static {ret} {cname}({params}) {{",
                "    // TODO: перенести логику из ASM",
            ]
            if ret != "void":
                body_lines.append("    return 0;")
            body_lines.extend(["}", ""])
            lines.extend(body_lines)

    if not main_taken:
        lines.extend([
            "// Техническая точка входа для сборки скелета; это НЕ реконструированная логика.",
            "int main(void) {",
            "    // TODO: определить запуск/инициализацию по исходной прошивке или ASM.",
            "    for (;;) {}",
            "}",
            "",
        ])

    return "\n".join(lines)
