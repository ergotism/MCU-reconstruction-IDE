"""
Реестр инструментов (tools) для отдельного внутреннего AI-агента анализа прошивок.

Все write-инструменты:
- валидируют аргументы через Pydantic v2;
- жёстко фиксируют слой `layer="ai"` (пользовательские и импортированные аннотации защищены);
- не обращаются к файловой системе, subprocess, сети или виджетам GUI.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple, Type

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from core.ai.ai_orchestrator import AIOrchestrator
from core.analysis.analysis_db import AnalysisDB, normalize_address
from core.analysis.chunker import chunk_text
from core.mcu_profiles import get_mcu_profile

_MAX_TOOL_OUTPUT_CHARS = 12_000


@dataclass
class AgentContext:
    """Изолированный контекст выполнения внутреннего AI-агента."""

    db: AnalysisDB
    raw_asm: str = ""
    cpp_code: str = ""
    mcu_type: str = "atmega328p"
    read_only: bool = False
    author: str = "FirmwareAgent"
    inspector: Any = None  # Optional[BinaryInspector]


@dataclass
class ToolCallRecord:
    """Запись одного вызова инструмента в трассе запуска агента."""

    step: int
    name: str
    arguments: Dict[str, Any]
    ok: bool
    is_write: bool
    changed: bool = False
    shadowed_by: Optional[str] = None
    before_value: str = ""
    after_value: str = ""
    target_address: str = ""
    target_key: str = ""
    duration_ms: float = 0.0
    error: str = ""
    summary: str = ""
    data: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AgentTool:
    name: str
    description: str
    args_model: Type[BaseModel]
    handler: Callable[[AgentContext, BaseModel], Dict[str, Any]]
    is_write: bool = False

    def to_openai_schema(self) -> Dict[str, Any]:
        schema = self.args_model.model_json_schema()
        schema.pop("title", None)
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": schema,
            },
        }


# ---------------------------------------------------------------------------
# Pydantic-схемы аргументов инструментов
# ---------------------------------------------------------------------------

class ListFunctionsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    filter_text: str = Field(default="", description="Подстрока для фильтрации по имени, адресу или тегу.")
    offset: int = Field(default=0, ge=0, description="Смещение для пагинации.")
    limit: int = Field(default=40, ge=1, le=200, description="Максимум функций в ответе.")


class GetFunctionAsmArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    identifier: str = Field(..., min_length=1, description="Имя функции (исходное или новое) либо адрес (напр. 0x0010).")
    chunk_index: int = Field(default=0, ge=0, description="Номер чанка для больших функций (с 0).")
    max_chars: int = Field(default=8000, ge=512, le=20000, description="Максимальный размер чанка в символах.")
    with_annotations: bool = Field(default=True, description="Наложить текущие комментарии и заголовки из AnalysisDB.")


class SearchAsmArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(..., min_length=1, max_length=200, description="Строка или регулярное выражение для поиска.")
    is_regex: bool = Field(default=False, description="Интерпретировать query как regex (с ограничением сложности).")
    max_results: int = Field(default=30, ge=1, le=100, description="Максимум совпадений.")


class GetXrefsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    identifier: str = Field(..., min_length=1, description="Имя функции/метки или адрес (напр. sub_0010 или 0x0010).")
    max_mentions: int = Field(default=25, ge=1, le=100, description="Максимум текстовых упоминаний в листинге.")


class GetAnnotationsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    address_or_key: str = Field(default="", description="Адрес/ключ для фильтрации, или пусто для общей сводки БД.")


class GetMcuInfoArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    include_vectors: bool = Field(default=False, description="Включить таблицу векторов прерываний профиля.")


class ListStringsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(default="", max_length=200, description="Подстрока для фильтрации (без учёта регистра).")
    encoding: Literal["all", "ascii", "utf-16le", "utf-16be"] = Field(default="all", description="Фильтр кодировки.")
    min_len: int = Field(default=4, ge=2, le=64, description="Минимальная длина строки.")
    offset: int = Field(default=0, ge=0, description="Смещение для пагинации.")
    limit: int = Field(default=50, ge=1, le=200, description="Максимум строк в ответе.")


class ReadBytesArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    address: str = Field(..., min_length=1, description="Начальный адрес (напр. 0x08000000 или 0x0100).")
    length: int = Field(default=64, ge=1, le=1024, description="Количество байт (1..1024).")
    encoding: Literal["hex", "u16le", "u16be", "u32le", "u32be"] = Field(
        default="hex",
        description="Формат: hex (+ ASCII) или массив целых чисел (для таблиц/векторов).",
    )


class RenameFunctionArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    address: str = Field(..., min_length=1, description="Адрес функции (напр. 0x0010) или её текущее/исходное имя.")
    new_name: str = Field(..., min_length=1, max_length=64, description="Новое валидное имя функции (C-идентификатор).")
    rationale: str = Field(default="", max_length=500, description="Краткое обоснование на основе анализа кода.")
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0, description="Уверенность от 0.0 до 1.0.")


class RenameVariableArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    address_or_reg: str = Field(..., min_length=1, max_length=64, description="Регистр (r24, r0) или адрес SRAM/MMIO (0x0100).")
    new_name: str = Field(..., min_length=1, max_length=64, description="Новое валидное имя переменной/символа.")
    scope: str = Field(default="", max_length=64, description="Имя функции для локальной переменной (пусто для глобальной).")
    kind: Literal["variable", "global", "label", "register"] = Field(default="variable")
    var_type: str = Field(default="", max_length=64, description="Предполагаемый тип C (напр. uint8_t, volatile uint16_t).")
    rationale: str = Field(default="", max_length=500, description="Обоснование.")


class SetCommentArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    address: str = Field(..., min_length=1, description="Адрес инструкции или функции (напр. 0x0014).")
    text: str = Field(..., min_length=1, max_length=2000, description="Текст комментария.")
    kind: Literal["eol", "pre", "post", "function"] = Field(default="eol", description="Позиция комментария.")
    rationale: str = Field(default="", max_length=300, description="Краткое обоснование.")


class SetFunctionSummaryArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    address: str = Field(..., min_length=1, description="Адрес функции или её имя.")
    summary: str = Field(..., min_length=1, max_length=2000, description="Краткое описание назначения функции.")
    prototype: str = Field(default="", max_length=256, description="Предполагаемый C-прототип (напр. uint8_t read_adc(uint8_t ch)).")
    tags: List[str] = Field(default_factory=list, description="Теги (напр. ['uart', 'isr', 'init', 'can', 'checksum']).")


class AddFindingArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    address: str = Field(..., min_length=1, description="Адрес или имя функции.")
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] = Field(default="MEDIUM")
    category: str = Field(default="general", max_length=64, description="Категория (race_condition, overflow, missing_volatile, ...).")
    description: str = Field(..., min_length=1, max_length=2000, description="Фактическое описание проблемы.")


class DefineTypeArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(..., min_length=1, max_length=64, description="Имя типа / структуры.")
    definition: str = Field(..., min_length=1, max_length=2000, description="Определение на C (typedef/struct/enum без #include).")
    rationale: str = Field(default="", max_length=400, description="Обоснование.")


# ---------------------------------------------------------------------------
# Реализация обработчиков инструментов
# ---------------------------------------------------------------------------

def _resolve_fn_address(db: AnalysisDB, address_or_name: str) -> str:
    fn = db.find_function(address_or_name)
    if fn is not None:
        return fn.address_hex
    return address_or_name


def _tool_list_functions(ctx: AgentContext, args: ListFunctionsArgs) -> Dict[str, Any]:
    needle = args.filter_text.strip().lower()
    rows = []
    for fn in sorted(ctx.db.functions.values(), key=lambda f: f.address):
        res = ctx.db.resolve_function_name(fn.address_hex)
        if needle:
            hay = " ".join([
                fn.address_hex.lower(),
                fn.original_name.lower(),
                res["name"].lower(),
                " ".join(fn.tags).lower(),
            ])
            if needle not in hay:
                continue
        rows.append({
            "address": fn.address_hex,
            "original_name": fn.original_name,
            "name": res["name"],
            "layer": res["layer"],
            "is_entry": fn.is_entry,
            "callers_count": len(fn.callers),
            "callees_count": len(fn.callees),
            "tags": list(fn.tags),
        })
    total = len(rows)
    sliced = rows[args.offset : args.offset + args.limit]
    return {"total": total, "offset": args.offset, "functions": sliced}


def _tool_get_function_asm(ctx: AgentContext, args: GetFunctionAsmArgs) -> Dict[str, Any]:
    if not ctx.raw_asm.strip():
        raise ValueError("Ассемблерный листинг не загружен.")

    fn = ctx.db.find_function(args.identifier)
    target_label = fn.original_name if fn is not None else args.identifier.strip()
    known_names = [f.original_name for f in ctx.db.functions.values()]

    body = AIOrchestrator.extract_function_asm(ctx.raw_asm, target_label, known_function_names=known_names)
    if not body and fn is None:
        raise ValueError(f"Функция или метка '{args.identifier}' не найдена в листинге.")
    if not body and fn is not None:
        raise ValueError(f"Метка '{fn.original_name}' ({fn.address_hex}) отсутствует в тексте листинга.")

    text = ctx.db.render_annotated_asm(body) if args.with_annotations else body
    chunks = chunk_text(
        text,
        max_chars=args.max_chars,
        overlap_lines=4,
        function_name=target_label,
        start_address=fn.address_hex if fn else "",
    )
    if not chunks:
        raise ValueError("Тело функции пусто.")
    if args.chunk_index >= len(chunks):
        raise ValueError(f"chunk_index={args.chunk_index} выходит за пределы (всего чанков: {len(chunks)}).")
    ch = chunks[args.chunk_index]
    resolved_name = ctx.db.resolve_function_name(fn.address_hex)["name"] if fn else target_label
    return {
        "identifier": target_label,
        "resolved_name": resolved_name,
        "address": fn.address_hex if fn else "",
        "chunk_index": ch.index,
        "total_chunks": ch.total,
        "asm": ch.text,
    }


def _tool_search_asm(ctx: AgentContext, args: SearchAsmArgs) -> Dict[str, Any]:
    if not ctx.raw_asm:
        return {"matches": [], "total_scanned_lines": 0}
    lines = ctx.raw_asm.splitlines()
    matches: List[Dict[str, Any]] = []

    if args.is_regex:
        try:
            rx = re.compile(args.query, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Некорректное регулярное выражение: {exc}") from exc
        for idx, line in enumerate(lines, start=1):
            if rx.search(line):
                matches.append({"line": idx, "text": line[:240]})
                if len(matches) >= args.max_results:
                    break
    else:
        q = args.query.lower()
        for idx, line in enumerate(lines, start=1):
            if q in line.lower():
                matches.append({"line": idx, "text": line[:240]})
                if len(matches) >= args.max_results:
                    break

    return {"matches": matches, "truncated": len(matches) >= args.max_results, "total_lines": len(lines)}


def _tool_get_xrefs(ctx: AgentContext, args: GetXrefsArgs) -> Dict[str, Any]:
    fn = ctx.db.find_function(args.identifier)
    needle = fn.original_name if fn else args.identifier.strip()
    callers = list(fn.callers) if fn else []
    callees = []
    if fn:
        for c in fn.callees:
            cf = ctx.db.find_function(c)
            if cf:
                rn = ctx.db.resolve_function_name(cf.address_hex)
                callees.append({"original": c, "resolved": rn["name"], "address": cf.address_hex})
            else:
                callees.append({"original": c, "resolved": c, "address": ""})

    mentions: List[Dict[str, Any]] = []
    if ctx.raw_asm:
        pat = re.compile(r"\b" + re.escape(needle) + r"\b")
        for idx, line in enumerate(ctx.raw_asm.splitlines(), start=1):
            if line.strip().startswith(f"{needle}:"):
                continue
            if pat.search(line):
                mentions.append({"line": idx, "text": line.strip()[:220]})
                if len(mentions) >= args.max_mentions:
                    break

    return {
        "target": needle,
        "address": fn.address_hex if fn else "",
        "callers": callers,
        "callees": callees,
        "mentions": mentions,
    }


def _tool_get_annotations(ctx: AgentContext, args: GetAnnotationsArgs) -> Dict[str, Any]:
    q = args.address_or_key.strip().lower()
    symbols = ctx.db.list_resolved_symbols()
    comments = [
        {
            "key": c.key,
            "address": c.address_hex,
            "kind": c.kind,
            "layers": {k: v.value for k, v in c.layers.items()},
        }
        for c in sorted(ctx.db.comments.values(), key=lambda x: (x.address, x.kind))
    ]
    findings = ctx.db.list_findings()
    if q:
        symbols = [s for s in symbols if q in s["key"].lower() or q in s["name"].lower() or q in s["address"].lower()]
        comments = [c for c in comments if q in c["key"].lower() or q in c["address"].lower()]
        findings = [f for f in findings if q in f["address"].lower() or q in f["category"].lower()]
    return {
        "counts": {
            "functions": len(ctx.db.functions),
            "symbols": len(symbols),
            "comments": len(comments),
            "findings": len(findings),
            "data_types": len(ctx.db.data_types),
        },
        "symbols": symbols[:60],
        "comments": comments[:60],
        "findings": findings[:40],
        "data_types": list(ctx.db.data_types.keys())[:40],
    }


def _tool_get_mcu_info(ctx: AgentContext, args: GetMcuInfoArgs) -> Dict[str, Any]:
    prof = get_mcu_profile(ctx.mcu_type) or {}
    info: Dict[str, Any] = {
        "mcu_type": ctx.mcu_type,
        "name": prof.get("name", ctx.mcu_type),
        "architecture": prof.get("architecture", ctx.db.architecture),
        "arch_variant": prof.get("arch_variant", prof.get("avr_arch", "")),
        "endianness": prof.get("endianness", "little"),
        "word_size": prof.get("word_size"),
        "address_bits": prof.get("address_bits"),
        "default_base_addr": hex(prof["default_base_addr"]) if "default_base_addr" in prof else None,
        "f_cpu": prof.get("f_cpu"),
        "flash_size": prof.get("flash_size"),
        "sram_size": prof.get("sram_size"),
        "eeprom_size": prof.get("eeprom_size"),
        "memory_map": prof.get("memory_map", []),
        "loaded_regions": [r.model_dump() for r in ctx.db.regions.values()],
        "functions_count": len(ctx.db.functions),
        "asm_lines": len(ctx.raw_asm.splitlines()) if ctx.raw_asm else 0,
    }
    if args.include_vectors:
        vecs = prof.get("vectors") or {}
        info["vectors"] = {f"0x{int(k):04X}": str(v) for k, v in sorted(vecs.items())}
    return info


def _tool_list_strings(ctx: AgentContext, args: ListStringsArgs) -> Dict[str, Any]:
    if ctx.inspector is None:
        raise ValueError("Бинарный образ прошивки не загружен — извлечение строк недоступно.")
    include_le = args.encoding in ("all", "utf-16le")
    include_be = True if args.encoding == "utf-16be" else (None if args.encoding == "all" else False)
    all_strings = ctx.inspector.extract_strings(
        min_len=args.min_len,
        include_utf16le=include_le,
        include_utf16be=include_be,
        max_strings=5000,
    )
    needle = args.query.strip().lower()
    filtered = []
    for s in all_strings:
        if args.encoding != "all" and s.encoding != args.encoding:
            continue
        if needle and needle not in s.text.lower() and needle not in s.address_hex.lower():
            continue
        filtered.append({
            "address": s.address_hex,
            "encoding": s.encoding,
            "length": s.length,
            "section": s.section,
            "text": s.text,
        })
    return {
        "total": len(filtered),
        "offset": args.offset,
        "strings": filtered[args.offset : args.offset + args.limit],
    }


def _tool_read_bytes(ctx: AgentContext, args: ReadBytesArgs) -> Dict[str, Any]:
    if ctx.inspector is None:
        raise ValueError("Бинарный образ прошивки не загружен — чтение байт недоступно.")
    addr_int, _ = normalize_address(args.address)
    info = ctx.inspector.read_bytes(addr_int, length=args.length, max_length=1024)
    out: Dict[str, Any] = {
        "address": info["address_hex"],
        "section": info["section"],
        "length": info["length"],
        "partial": info["partial"],
        "hex": info["hex"],
        "ascii": info["ascii"],
    }
    if args.encoding != "hex":
        out["values_format"] = args.encoding
        out["values"] = ctx.inspector.decode_integers(info["data"], args.encoding)
    return out


def _tool_rename_function(ctx: AgentContext, args: RenameFunctionArgs) -> Dict[str, Any]:
    addr = _resolve_fn_address(ctx.db, args.address)
    return ctx.db.set_function_name(
        addr,
        args.new_name,
        layer="ai",  # жёстко фиксировано!
        author=ctx.author,
        rationale=args.rationale,
        confidence=args.confidence,
    )


def _tool_rename_variable(ctx: AgentContext, args: RenameVariableArgs) -> Dict[str, Any]:
    return ctx.db.set_variable_name(
        args.address_or_reg,
        args.new_name,
        scope=args.scope,
        kind=args.kind,
        var_type=args.var_type,
        layer="ai",  # жёстко фиксировано!
        author=ctx.author,
        rationale=args.rationale,
    )


def _tool_set_comment(ctx: AgentContext, args: SetCommentArgs) -> Dict[str, Any]:
    return ctx.db.set_comment(
        args.address,
        args.text,
        kind=args.kind,
        layer="ai",  # жёстко фиксировано!
        author=ctx.author,
        rationale=args.rationale,
    )


def _tool_set_function_summary(ctx: AgentContext, args: SetFunctionSummaryArgs) -> Dict[str, Any]:
    addr = _resolve_fn_address(ctx.db, args.address)
    return ctx.db.set_function_summary(
        addr,
        args.summary,
        prototype=args.prototype,
        tags=args.tags,
        layer="ai",  # жёстко фиксировано!
        author=ctx.author,
    )


def _tool_add_finding(ctx: AgentContext, args: AddFindingArgs) -> Dict[str, Any]:
    return ctx.db.add_finding(
        address=args.address,
        severity=args.severity,
        category=args.category,
        description=args.description,
        layer="ai",  # жёстко фиксировано!
    )


def _tool_define_type(ctx: AgentContext, args: DefineTypeArgs) -> Dict[str, Any]:
    return ctx.db.define_type(
        name=args.name,
        definition=args.definition,
        layer="ai",  # жёстко фиксировано!
        author=ctx.author,
        rationale=args.rationale,
    )


class AgentToolRegistry:
    """Хранилище и диспетчер инструментов внутреннего AI-агента."""

    def __init__(self) -> None:
        self._tools: Dict[str, AgentTool] = {}

    def register(self, tool: AgentTool) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> Optional[AgentTool]:
        return self._tools.get(name)

    def list_tools(self, *, read_only: bool = False) -> List[AgentTool]:
        tools = list(self._tools.values())
        if read_only:
            tools = [t for t in tools if not t.is_write]
        return tools

    def to_openai_schemas(self, *, read_only: bool = False) -> List[Dict[str, Any]]:
        return [t.to_openai_schema() for t in self.list_tools(read_only=read_only)]

    def describe_for_json_prompt(self, *, read_only: bool = False) -> str:
        lines = []
        for t in self.list_tools(read_only=read_only):
            schema = t.args_model.model_json_schema()
            props = schema.get("properties", {})
            req = set(schema.get("required", []))
            params_desc = ", ".join(
                f"{k}{'*' if k in req else ''}: {v.get('type', 'any')}"
                for k, v in props.items()
            )
            mode = "WRITE[ai]" if t.is_write else "READ"
            lines.append(f"- {t.name}({params_desc}) [{mode}]: {t.description}")
        return "\n".join(lines)

    def execute(
        self,
        ctx: AgentContext,
        name: str,
        raw_arguments: Any,
        *,
        step: int = 0,
    ) -> Tuple[ToolCallRecord, str]:
        """Валидирует и выполняет один вызов инструмента; возвращает `(record, serialized_json)`."""
        t0 = time.monotonic()
        tool = self._tools.get(name)
        if isinstance(raw_arguments, str):
            try:
                parsed_args = json.loads(raw_arguments) if raw_arguments.strip() else {}
            except json.JSONDecodeError as exc:
                rec = ToolCallRecord(
                    step=step, name=name, arguments={}, ok=False, is_write=False,
                    error=f"Невалидный JSON аргументов: {exc}",
                    duration_ms=(time.monotonic() - t0) * 1000,
                )
                return rec, json.dumps({"ok": False, "error": rec.error}, ensure_ascii=False)
        elif isinstance(raw_arguments, dict):
            parsed_args = dict(raw_arguments)
        elif raw_arguments is None:
            parsed_args = {}
        else:
            rec = ToolCallRecord(
                step=step, name=name, arguments={}, ok=False, is_write=False,
                error="Аргументы инструмента должны быть JSON-объектом.",
                duration_ms=(time.monotonic() - t0) * 1000,
            )
            return rec, json.dumps({"ok": False, "error": rec.error}, ensure_ascii=False)

        if tool is None:
            rec = ToolCallRecord(
                step=step, name=name, arguments=parsed_args, ok=False, is_write=False,
                error=f"Неизвестный инструмент: {name!r}.",
                duration_ms=(time.monotonic() - t0) * 1000,
            )
            return rec, json.dumps({"ok": False, "error": rec.error}, ensure_ascii=False)

        if tool.is_write and ctx.read_only:
            rec = ToolCallRecord(
                step=step, name=name, arguments=parsed_args, ok=False, is_write=True,
                error="Режим 'Только чтение': изменение аннотаций запрещено.",
                duration_ms=(time.monotonic() - t0) * 1000,
            )
            return rec, json.dumps({"ok": False, "error": rec.error}, ensure_ascii=False)

        try:
            validated = tool.args_model.model_validate(parsed_args)
        except ValidationError as exc:
            err_msg = f"Ошибка валидации аргументов {name}: {exc}"
            rec = ToolCallRecord(
                step=step, name=name, arguments=parsed_args, ok=False, is_write=tool.is_write,
                error=err_msg,
                duration_ms=(time.monotonic() - t0) * 1000,
            )
            return rec, json.dumps({"ok": False, "error": err_msg}, ensure_ascii=False)

        before_val, target_addr_pre, target_key_pre = _snapshot_before_write(ctx, name, validated) if tool.is_write else ("", "", "")
        try:
            data = tool.handler(ctx, validated)
        except Exception as exc:
            rec = ToolCallRecord(
                step=step, name=name, arguments=validated.model_dump(), ok=False, is_write=tool.is_write,
                error=str(exc),
                duration_ms=(time.monotonic() - t0) * 1000,
            )
            return rec, json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

        changed = bool(data.get("changed", False)) if isinstance(data, dict) else False
        shadowed_by = data.get("shadowed_by") if isinstance(data, dict) else None
        after_val, target_addr_post, target_key_post = _snapshot_after_write(name, validated.model_dump(), data) if (tool.is_write and isinstance(data, dict)) else ("", "", "")
        rec = ToolCallRecord(
            step=step,
            name=name,
            arguments=validated.model_dump(),
            ok=True,
            is_write=tool.is_write,
            changed=changed,
            shadowed_by=shadowed_by,
            before_value=before_val,
            after_value=after_val,
            target_address=target_addr_post or target_addr_pre,
            target_key=target_key_post or target_key_pre,
            duration_ms=(time.monotonic() - t0) * 1000,
            summary=_summarize_tool_result(name, validated.model_dump(), data),
            data=data if isinstance(data, dict) else {},
        )
        payload = json.dumps({"ok": True, "data": data}, ensure_ascii=False)
        if len(payload) > _MAX_TOOL_OUTPUT_CHARS:
            payload = json.dumps(
                {
                    "ok": True,
                    "truncated": True,
                    "preview": payload[: _MAX_TOOL_OUTPUT_CHARS - 200],
                },
                ensure_ascii=False,
            )
        return rec, payload


def _snapshot_before_write(ctx: AgentContext, name: str, args: BaseModel) -> tuple[str, str, str]:
    """Снимает текущее активное значение до записи (для отображения Было -> Стало в ревью)."""
    try:
        if name == "rename_function":
            addr = _resolve_fn_address(ctx.db, getattr(args, "address", ""))
            rn = ctx.db.resolve_function_name(addr)
            return str(rn["name"]), str(rn["address"]), f"func:{rn['address']}"
        if name == "rename_variable":
            raw = str(getattr(args, "address_or_reg", "")).strip()
            scope = str(getattr(args, "scope", "")).strip()
            kind = str(getattr(args, "kind", "variable"))
            try:
                _, norm = normalize_address(raw)
            except ValueError:
                norm = raw
            key = f"{kind}:{scope}:{norm}" if scope else f"{kind}:{norm}"
            sym = ctx.db.resolve_symbol(key)
            return (str(sym["name"]) if sym else norm), norm, key
        if name == "set_comment":
            _, addr_hex = normalize_address(getattr(args, "address", ""))
            kind = getattr(args, "kind", "eol")
            cur = ctx.db.resolve_comment(addr_hex, kind)
            return (str(cur["text"]) if cur else "(пусто)"), addr_hex, f"{addr_hex}:{kind}"
        if name == "set_function_summary":
            addr = _resolve_fn_address(ctx.db, getattr(args, "address", ""))
            _, addr_hex = normalize_address(addr)
            fn = ctx.db.functions.get(addr_hex)
            if fn and fn.summary_layers:
                for lyr in ("user", "imported", "ai"):
                    if lyr in fn.summary_layers:
                        return fn.summary_layers[lyr].value[:80], addr_hex, addr_hex
            return "(пусто)", addr_hex, addr_hex
        if name == "add_finding":
            addr = str(getattr(args, "address", ""))
            return "(новое)", addr, addr
        if name == "define_type":
            tname = str(getattr(args, "name", ""))
            rec = ctx.db.data_types.get(tname)
            if rec and rec.layers:
                for lyr in ("user", "imported", "ai"):
                    if lyr in rec.layers:
                        return rec.layers[lyr].value[:80], tname, tname
            return "(новый тип)", tname, tname
    except Exception:
        pass
    return "", "", ""


def _snapshot_after_write(name: str, args: Dict[str, Any], data: Dict[str, Any]) -> tuple[str, str, str]:
    if name in ("rename_function", "rename_variable"):
        return str(data.get("proposed_value") or args.get("new_name", "")), str(data.get("address") or args.get("address_or_reg", "")), str(data.get("key", ""))
    if name == "set_comment":
        return str(args.get("text", "")), str(data.get("address", "")), str(data.get("key", ""))
    if name == "set_function_summary":
        proto = str(args.get("prototype", "")).strip()
        summ = str(args.get("summary", ""))
        after = f"{proto} — {summ}" if proto else summ
        return after, str(data.get("address", "")), str(data.get("address", ""))
    if name == "add_finding":
        return f"[{args.get('severity')}] {args.get('category')}: {args.get('description', '')}", str(args.get("address", "")), str((data.get("finding") or {}).get("id", ""))
    if name == "define_type":
        return str(args.get("definition", "")), str(args.get("name", "")), str(args.get("name", ""))
    return "", "", ""


def _summarize_tool_result(name: str, args: Dict[str, Any], data: Dict[str, Any]) -> str:
    if name == "rename_function":
        base = f"{data.get('original_name')} -> {data.get('proposed_value')}"
        if data.get("shadowed_by"):
            return f"{base} (перекрыто слоем {data['shadowed_by']}: {data.get('effective_value')})"
        return base
    if name == "rename_variable":
        return f"{data.get('original_name')} -> {data.get('proposed_value')}"
    if name == "set_comment":
        return f"{data.get('address')} ({data.get('kind')}): {args.get('text', '')[:60]}"
    if name == "set_function_summary":
        return f"{data.get('address')}: {args.get('summary', '')[:60]}"
    if name == "add_finding":
        return f"[{args.get('severity')}] @ {args.get('address')}: {args.get('description', '')[:60]}"
    if name == "define_type":
        return f"type {args.get('name')}"
    if name == "list_functions":
        return f"{len(data.get('functions', []))} / {data.get('total', 0)} функций"
    if name == "get_function_asm":
        return f"{data.get('identifier')} (chunk {data.get('chunk_index', 0) + 1}/{data.get('total_chunks', 1)})"
    if name == "search_asm":
        return f"'{args.get('query')}' -> {len(data.get('matches', []))} совпадений"
    if name == "list_strings":
        return f"{len(data.get('strings', []))} / {data.get('total', 0)} строк"
    if name == "read_bytes":
        return f"{data.get('address')} ({data.get('length', 0)} байт)"
    return "OK"


def build_default_registry() -> AgentToolRegistry:
    """Создаёт стандартный реестр инструментов внутреннего AI-агента."""
    reg = AgentToolRegistry()
    reg.register(AgentTool(
        name="list_functions",
        description="Список функций и точек входа прошивки с текущими именами, тегами и счётчиками callers/callees.",
        args_model=ListFunctionsArgs,
        handler=_tool_list_functions,
        is_write=False,
    ))
    reg.register(AgentTool(
        name="get_function_asm",
        description="Возвращает ассемблерный код одной функции (с поддержкой чанкинга для больших функций).",
        args_model=GetFunctionAsmArgs,
        handler=_tool_get_function_asm,
        is_write=False,
    ))
    reg.register(AgentTool(
        name="search_asm",
        description="Поиск строки или regex по всему ассемблерному листингу.",
        args_model=SearchAsmArgs,
        handler=_tool_search_asm,
        is_write=False,
    ))
    reg.register(AgentTool(
        name="get_xrefs",
        description="Входящие/исходящие вызовы (callers/callees) и упоминания метки в листинге.",
        args_model=GetXrefsArgs,
        handler=_tool_get_xrefs,
        is_write=False,
    ))
    reg.register(AgentTool(
        name="get_annotations",
        description="Возвращает текущие аннотации (символы, комментарии, находки, типы) из всех слоёв AnalysisDB.",
        args_model=GetAnnotationsArgs,
        handler=_tool_get_annotations,
        is_write=False,
    ))
    reg.register(AgentTool(
        name="get_mcu_info",
        description="Информация о профиле МК/ЭБУ: архитектура, endianness, память, загруженные сегменты.",
        args_model=GetMcuInfoArgs,
        handler=_tool_get_mcu_info,
        is_write=False,
    ))
    reg.register(AgentTool(
        name="list_strings",
        description="Возвращает извлечённые из прошивки ASCII и UTF-16 строки с адресами и поиском.",
        args_model=ListStringsArgs,
        handler=_tool_list_strings,
        is_write=False,
    ))
    reg.register(AgentTool(
        name="read_bytes",
        description="Читает сырые байты (1..1024) по адресу; поддерживает hex и декодирование u16le/u16be/u32le/u32be для таблиц.",
        args_model=ReadBytesArgs,
        handler=_tool_read_bytes,
        is_write=False,
    ))
    reg.register(AgentTool(
        name="rename_function",
        description="Переименовывает функцию в слое 'ai' (не перезаписывает слои 'user' и 'imported').",
        args_model=RenameFunctionArgs,
        handler=_tool_rename_function,
        is_write=True,
    ))
    reg.register(AgentTool(
        name="rename_variable",
        description="Задаёт имя переменной, глобального символа или MMIO-регистра в слое 'ai'.",
        args_model=RenameVariableArgs,
        handler=_tool_rename_variable,
        is_write=True,
    ))
    reg.register(AgentTool(
        name="set_comment",
        description="Добавляет или обновляет комментарий (eol/pre/post/function) по адресу в слое 'ai'.",
        args_model=SetCommentArgs,
        handler=_tool_set_comment,
        is_write=True,
    ))
    reg.register(AgentTool(
        name="set_function_summary",
        description="Сохраняет краткое описание, C-прототип и теги функции в слое 'ai'.",
        args_model=SetFunctionSummaryArgs,
        handler=_tool_set_function_summary,
        is_write=True,
    ))
    reg.register(AgentTool(
        name="add_finding",
        description="Добавляет найденную ошибку, баг или уязвимость в AnalysisDB.",
        args_model=AddFindingArgs,
        handler=_tool_add_finding,
        is_write=True,
    ))
    reg.register(AgentTool(
        name="define_type",
        description="Определяет C-структуру/тип (typedef/struct/enum) в слое 'ai'.",
        args_model=DefineTypeArgs,
        handler=_tool_define_type,
        is_write=True,
    ))
    return reg
