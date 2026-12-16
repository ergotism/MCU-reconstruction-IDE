"""Чанкинг больших ассемблерных листингов и функций для ограниченного контекста LLM."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, List


@dataclass(frozen=True)
class CodeChunk:
    """Один фрагмент кода с привязкой к строкам и (при наличии) функции."""

    index: int
    total: int
    start_line: int       # 1-based inclusive
    end_line: int         # 1-based inclusive
    text: str
    function_name: str = ""
    start_address: str = ""


def chunk_text(
    text: str,
    max_chars: int = 8000,
    overlap_lines: int = 4,
    function_name: str = "",
    start_address: str = "",
) -> List[CodeChunk]:
    """
    Разбивает произвольный текст на фрагменты строго по границам строк,
    не превышая `max_chars` (если одиночная строка длиннее `max_chars`, она
    безопасно усекается с пометкой `... [truncated]`).
    """
    if max_chars < 256:
        raise ValueError("max_chars должен быть не меньше 256.")
    overlap = max(0, int(overlap_lines))
    lines = text.splitlines()
    if not lines:
        return []

    raw_chunks: list[tuple[int, int, str]] = []
    n = len(lines)
    i = 0

    while i < n:
        buf: list[str] = []
        size = 0
        start_idx = i

        while i < n:
            line = lines[i]
            if len(line) > max_chars - 32:
                line = line[: max_chars - 32] + " ... [truncated]"
            add_len = len(line) + (1 if buf else 0)
            if buf and size + add_len > max_chars:
                break
            buf.append(line)
            size += add_len
            i += 1

        end_idx = i - 1
        raw_chunks.append((start_idx + 1, end_idx + 1, "\n".join(buf)))

        if i < n and overlap > 0:
            # Сдвигаем назад не больше, чем на половину текущего чанка, чтобы гарантировать прогресс
            step_back = min(overlap, max(0, (end_idx - start_idx)))
            i -= step_back

    total = len(raw_chunks)
    return [
        CodeChunk(
            index=idx,
            total=total,
            start_line=s,
            end_line=e,
            text=body,
            function_name=function_name,
            start_address=start_address,
        )
        for idx, (s, e, body) in enumerate(raw_chunks)
    ]


def chunk_asm_by_functions(
    full_asm: str,
    functions: Iterable[dict[str, Any]],
    max_chars: int = 8000,
    overlap_lines: int = 4,
) -> List[CodeChunk]:
    """
    Группирует ассемблерный листинг по границам функций.
    - Мелкие функции объединяются в один чанк (до `max_chars`), экономя запросы.
    - Крупные функции (> `max_chars`) режутся на под-чанки с перекрытием строк.
    - Если функции не переданы или их метки не найдены, выполняется `chunk_text()`.
    """
    if max_chars < 256:
        raise ValueError("max_chars должен быть не меньше 256.")

    lines = full_asm.splitlines()
    if not lines:
        return []

    func_list = [f for f in functions if isinstance(f, dict) and f.get("name")]
    if not func_list:
        return chunk_text(full_asm, max_chars=max_chars, overlap_lines=overlap_lines)

    # Находим строки-заголовки меток
    label_to_line: dict[str, int] = {}
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if ":" in stripped and not stripped.startswith(";"):
            head = stripped.split(":", 1)[0].strip()
            if head and " " not in head and head not in label_to_line:
                label_to_line[head] = idx

    located: list[tuple[int, str, str]] = []
    for fn in func_list:
        name = str(fn["name"])
        if name in label_to_line:
            located.append((label_to_line[name], name, str(fn.get("address_hex", ""))))

    if not located:
        return chunk_text(full_asm, max_chars=max_chars, overlap_lines=overlap_lines)

    located.sort(key=lambda item: item[0])

    # Извлекаем интервалы функций
    blocks: list[tuple[int, int, str, str, str]] = []
    for pos, (start_line_idx, name, addr_hex) in enumerate(located):
        end_line_idx = located[pos + 1][0] if pos + 1 < len(located) else len(lines)
        body = "\n".join(lines[start_line_idx:end_line_idx])
        blocks.append((start_line_idx + 1, end_line_idx, name, addr_hex, body))

    # Упаковываем в чанки
    assembled: list[tuple[int, int, str, str, str]] = []
    cur_start: int | None = None
    cur_end = 0
    cur_names: list[str] = []
    cur_addr = ""
    cur_parts: list[str] = []
    cur_len = 0

    def flush() -> None:
        nonlocal cur_start, cur_end, cur_names, cur_addr, cur_parts, cur_len
        if cur_start is not None and cur_parts:
            assembled.append((cur_start, cur_end, ", ".join(cur_names), cur_addr, "\n".join(cur_parts)))
        cur_start = None
        cur_end = 0
        cur_names = []
        cur_addr = ""
        cur_parts = []
        cur_len = 0

    for s_line, e_line, name, addr_hex, body in blocks:
        if len(body) > max_chars:
            flush()
            sub_chunks = chunk_text(
                body,
                max_chars=max_chars,
                overlap_lines=overlap_lines,
                function_name=name,
                start_address=addr_hex,
            )
            for sc in sub_chunks:
                assembled.append((
                    s_line + sc.start_line - 1,
                    s_line + sc.end_line - 1,
                    name,
                    addr_hex,
                    sc.text,
                ))
            continue

        add_len = len(body) + (1 if cur_parts else 0)
        if cur_parts and cur_len + add_len > max_chars:
            flush()

        if cur_start is None:
            cur_start = s_line
            cur_addr = addr_hex
        cur_end = e_line
        cur_names.append(name)
        cur_parts.append(body)
        cur_len += add_len

    flush()

    total = len(assembled)
    return [
        CodeChunk(
            index=idx,
            total=total,
            start_line=s,
            end_line=e,
            text=body,
            function_name=fn_label,
            start_address=addr_hex,
        )
        for idx, (s, e, fn_label, addr_hex, body) in enumerate(assembled)
    ]
