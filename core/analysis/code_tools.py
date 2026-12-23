"""
Вспомогательные функции (без Qt) для навигации, поиска определений и структуры
ASM и C/C++ кода в редакторах MCU Reconstruction IDE.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional

_ADDR_COMMENT_RE = re.compile(r";\s*0x([0-9a-fA-F]+)\b")
_ASM_LABEL_RE = re.compile(r"^\s*([A-Za-z_.][A-Za-z0-9_.]*):(?:\s*(;.*))?$")
_ORIG_LABEL_RE = re.compile(r";\s*orig:\s*([A-Za-z_.][A-Za-z0-9_.]*)\b")
_ERASED_RANGE_RE = re.compile(r": erased flash 0x([0-9a-fA-F]+)\.\.0x([0-9a-fA-F]+)")

_CPP_ISR_RE = re.compile(r"^\s*ISR\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")
_CPP_TYPE_RE = re.compile(r"^\s*(?:typedef\s+)?(struct|class|enum)\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_CPP_FUNC_RE = re.compile(
    r"^\s*(?:(?:static|inline|extern|virtual|constexpr|const|volatile|unsigned|signed|struct|__attribute__\s*\(\([^)]*\)\))\s+)*"
    r"[A-Za-z_][A-Za-z0-9_:*&<> ]*\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;{}]*)\)\s*(?:const\s*)?(?:\{|$)"
)
_CPP_CONTROL_WORDS = frozenset({"if", "for", "while", "switch", "catch", "else", "do", "return", "sizeof", "ISR"})


def extract_asm_line_address(line: str) -> Optional[str]:
    """Извлекает нормализованный адрес (например, '0x0042') из комментария строки ASM."""
    m = _ADDR_COMMENT_RE.search(line or "")
    if not m:
        return None
    val = int(m.group(1), 16)
    width = 8 if val > 0xFFFF else 4
    return f"0x{val:0{width}X}"


def extract_asm_label(line: str) -> Optional[str]:
    """Возвращает имя метки в начале строки ASM (если это строка-метка)."""
    m = _ASM_LABEL_RE.match(line or "")
    return m.group(1) if m else None


def find_asm_symbol_line(
    asm_text: str,
    token: str,
    *,
    address_hint: Optional[str] = None,
) -> Optional[int]:
    """
    Возвращает 1-based номер строки определения метки или адреса `token` в ASM.
    Поддерживает как `sub_0042`, так и `0x0042`, а также переименованные метки
    в overlay-режиме (`uart0_putc:  ; orig: sub_0042`).
    """
    needle = (token or "").strip().rstrip(":")
    if not needle and not address_hint:
        return None

    addr_needle: Optional[int] = None
    if re.fullmatch(r"0x[0-9a-fA-F]+", needle):
        addr_needle = int(needle, 16)
    elif address_hint and re.fullmatch(r"0x[0-9a-fA-F]+", address_hint.strip()):
        addr_needle = int(address_hint.strip(), 16)

    addr_match_line: Optional[int] = None
    erased_line: Optional[int] = None  # адрес внутри свёрнутого участка 0xFF
    lines = asm_text.splitlines()
    for idx, line in enumerate(lines, start=1):
        lbl = extract_asm_label(line)
        if lbl and needle and lbl == needle:
            return idx
        if needle:
            mo = _ORIG_LABEL_RE.search(line)
            if mo and mo.group(1) == needle:
                return idx
        if addr_needle is not None and addr_match_line is None:
            ma = _ADDR_COMMENT_RE.search(line)
            if ma and int(ma.group(1), 16) == addr_needle:
                addr_match_line = idx
            elif ma and (run := _ERASED_RANGE_RE.search(line)):
                if int(run.group(1), 16) < addr_needle <= int(run.group(2), 16):
                    erased_line = idx
    return addr_match_line or erased_line


_CPP_ATTRIBUTE_RE = re.compile(r"__attribute__\s*\(\((?:[^()]|\([^()]*\))*\)\)")


def extract_cpp_outline(cpp_code: str) -> List[Dict[str, object]]:
    """
    Извлекает список `ISR`, `struct`/`class`/`enum` и функций из C/C++ файла
    для выпадающего меню быстрой навигации (Outline).
    """
    items: List[Dict[str, object]] = []
    if not cpp_code:
        return items
    lines = cpp_code.splitlines()
    in_block_comment = False
    in_macro = False
    for idx, raw in enumerate(lines, start=1):
        line = raw
        if in_macro or line.lstrip().startswith("#"):
            in_macro = line.rstrip().endswith("\\")
            continue
        if in_block_comment:
            end_i = line.find("*/")
            if end_i < 0:
                continue
            line = line[end_i + 2 :]
            in_block_comment = False
        while "/*" in line:
            s_i = line.find("/*")
            e_i = line.find("*/", s_i + 2)
            if e_i < 0:
                line = line[:s_i]
                in_block_comment = True
                break
            line = line[:s_i] + " " + line[e_i + 2 :]
        code = _CPP_ATTRIBUTE_RE.sub(" ", line.split("//", 1)[0]).rstrip()
        if not code:
            continue

        m_isr = _CPP_ISR_RE.match(code)
        if m_isr:
            items.append({"line": idx, "kind": "ISR", "name": m_isr.group(1), "label": f"ISR({m_isr.group(1)})"})
            continue

        m_type = _CPP_TYPE_RE.match(code)
        if m_type and "{" in code:
            items.append({
                "line": idx,
                "kind": m_type.group(1),
                "name": m_type.group(2),
                "label": f"{m_type.group(1)} {m_type.group(2)}",
            })
            continue

        m_fn = _CPP_FUNC_RE.match(code)
        if m_fn:
            fname = m_fn.group(1)
            params = " ".join(m_fn.group(2).split())
            if fname in _CPP_CONTROL_WORDS:
                continue
            # Пропускаем вызовы функций на уровне строки (без возвращаемого типа или с ';')
            if code.endswith(";"):
                continue
            # Требуем '{' на этой или следующей непустой строке
            has_brace = "{" in code
            if not has_brace:
                for nxt in lines[idx : idx + 2]:
                    ns = nxt.strip()
                    if ns.startswith("{"):
                        has_brace = True
                        break
                    if ns:
                        break
            if has_brace:
                short_p = params if len(params) <= 28 else (params[:25] + "...")
                items.append({
                    "line": idx,
                    "kind": "func",
                    "name": fname,
                    "label": f"{fname}({short_p})",
                })
    return items


def find_cpp_definition(cpp_code: str, symbol: str) -> Optional[int]:
    """Ищет 1-based номер строки определения функции, типа, макроса или переменной в C/C++."""
    sym = (symbol or "").strip()
    if not sym:
        return None
    for item in extract_cpp_outline(cpp_code):
        if item["name"] == sym:
            return int(item["line"])
    pat_def = re.compile(rf"^\s*#\s*define\s+{re.escape(sym)}\b")
    pat_var = re.compile(
        rf"^\s*(?:(?:static|extern|const|volatile|unsigned|signed|struct)\s+)*"
        rf"[A-Za-z_][A-Za-z0-9_:*&<> ]*\b{re.escape(sym)}\s*(?:\[|=|;)"
    )
    for idx, line in enumerate(cpp_code.splitlines(), start=1):
        code = line.split("//", 1)[0]
        if pat_def.match(code) or pat_var.match(code):
            return idx
    return None
