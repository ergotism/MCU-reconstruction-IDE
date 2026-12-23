"""
Постоянная база анализа прошивки (AnalysisDB / IR) со слоями аннотаций и Undo/Redo.

Приоритет слоёв (от высшего к низшему):
    user > imported > ai > auto > исходное имя / значение

Внутренний AI-агент пишет строго в слой "ai" и никогда не перезаписывает
ручную разметку пользователя ("user") или импортированные символы ("imported").
Поддерживаются транзакции: весь запуск AI-агента откатывается одним `undo()`.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Literal, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field

AnnotationLayer = Literal["user", "imported", "ai", "auto"]
CommentKind = Literal["eol", "pre", "post", "function", "detail"]
CommentVerbosity = Literal["compact", "verbose"]
SymbolKind = Literal["function", "variable", "global", "label", "register"]
FindingSeverity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
FindingStatus = Literal["open", "confirmed", "dismissed"]

LAYER_PRIORITY: Tuple[AnnotationLayer, ...] = ("user", "imported", "ai", "auto")
_LAYER_RANK: Dict[str, int] = {name: idx for idx, name in enumerate(LAYER_PRIORITY)}

SCHEMA_VERSION = 1
DEFAULT_MAX_HISTORY = 200

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_C_KEYWORDS = frozenset({
    "auto", "break", "case", "char", "const", "continue", "default", "do",
    "double", "else", "enum", "extern", "float", "for", "goto", "if",
    "inline", "int", "long", "register", "restrict", "return", "short",
    "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
    "unsigned", "void", "volatile", "while", "bool", "true", "false",
    "class", "public", "private", "protected", "namespace", "template",
    "typename", "nullptr", "new", "delete", "this", "operator", "virtual",
})
_AVR_REGS = frozenset({*(f"r{i}" for i in range(32)), "x", "y", "z", "sp", "sreg", "pc"})
_ADDR_COMMENT_RE = re.compile(r";\s*0x([0-9a-fA-F]+)\b")
_LABEL_LINE_RE = re.compile(r"^([A-Za-z_.][A-Za-z0-9_.]*):(?:\s*(;.*))?$")
_DANGEROUS_TYPE_RE = re.compile(r"(?im)^\s*#\s*(?:include|include_next|embed)\b|\.(?:incbin|include)\b")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_address(addr: int | str) -> Tuple[int, str]:
    """Приводит адрес (`0x10`, `'10'`, `16`) к `(int, '0x0010')` (или шире для >16 бит)."""
    if isinstance(addr, bool):
        raise ValueError(f"Некорректный адрес: {addr!r}")
    if isinstance(addr, int):
        val = addr
    elif isinstance(addr, str):
        raw = addr.strip()
        if not raw:
            raise ValueError("Адрес не может быть пустым.")
        if raw.lower().startswith("0x"):
            val = int(raw, 16)
        elif re.fullmatch(r"[0-9a-fA-F]+", raw) and any(c in "abcdefABCDEF" for c in raw):
            val = int(raw, 16)
        else:
            val = int(raw, 10)
    else:
        raise ValueError(f"Неподдерживаемый тип адреса: {type(addr).__name__}")

    if val < 0:
        raise ValueError(f"Адрес не может быть отрицательным: {val}")
    width = 8 if val > 0xFFFF else 4
    return val, f"0x{val:0{width}X}"


def is_valid_identifier(name: str, *, allow_registers: bool = False) -> bool:
    """Проверяет, что имя является безопасным идентификатором C/ASM."""
    if not isinstance(name, str) or not _IDENTIFIER_RE.match(name):
        return False
    low = name.lower()
    if low in _C_KEYWORDS:
        return False
    if not allow_registers and low in _AVR_REGS:
        return False
    return True


def _validate_layer(layer: str) -> AnnotationLayer:
    if layer not in _LAYER_RANK:
        raise ValueError(f"Недопустимый слой аннотации: {layer!r}. Доступны: {LAYER_PRIORITY}")
    return layer  # type: ignore[return-value]


def _sanitize_comment_text(text: str, multiline: bool) -> str:
    if not isinstance(text, str):
        raise ValueError("Текст комментария должен быть строкой.")
    cleaned = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = "".join(ch for ch in cleaned if ch == "\n" or ch == "\t" or ord(ch) >= 0x20)
    if not multiline:
        cleaned = " ".join(cleaned.splitlines())
    cleaned = cleaned.strip()
    if len(cleaned) > 2000:
        cleaned = cleaned[:2000].rstrip() + "..."
    return cleaned


# ---------------------------------------------------------------------------
# Pydantic-модели записей AnalysisDB
# ---------------------------------------------------------------------------

class LayeredValue(BaseModel):
    model_config = ConfigDict(extra="ignore")

    value: str
    layer: AnnotationLayer
    author: str = ""
    updated_at: str = Field(default_factory=_utc_now_iso)
    confidence: Optional[float] = None
    rationale: str = ""
    verbosity: CommentVerbosity = "compact"


class FunctionRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    address: int
    address_hex: str
    original_name: str
    callers: List[str] = Field(default_factory=list)
    callees: List[str] = Field(default_factory=list)
    segment: str = ""
    size: Optional[int] = None
    is_entry: bool = False
    summary_layers: Dict[str, LayeredValue] = Field(default_factory=dict)
    prototype_layers: Dict[str, LayeredValue] = Field(default_factory=dict)
    tags: List[str] = Field(default_factory=list)


class SymbolAnnotation(BaseModel):
    model_config = ConfigDict(extra="ignore")

    key: str
    kind: SymbolKind
    original_name: str = ""
    address_hex: str = ""
    scope: str = ""
    var_type: str = ""
    layers: Dict[str, LayeredValue] = Field(default_factory=dict)


class CommentEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")

    key: str               # f"{address_hex}:{kind}"
    address: int
    address_hex: str
    kind: CommentKind
    layers: Dict[str, LayeredValue] = Field(default_factory=dict)


class FindingRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    address: str
    severity: FindingSeverity = "INFO"
    category: str = "general"
    description: str
    layer: AnnotationLayer = "ai"
    status: FindingStatus = "open"
    created_at: str = Field(default_factory=_utc_now_iso)


class MemoryRegion(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    start: int
    end: int
    kind: str = "code"


class DataTypeRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    layers: Dict[str, LayeredValue] = Field(default_factory=dict)


class _MutationOp(BaseModel):
    """Атомарная обратимая операция над одной коллекцией БД."""

    collection: Literal["functions", "symbols", "comments", "findings", "data_types", "regions"]
    item_key: str
    before: Optional[Dict[str, Any]] = None
    after: Optional[Dict[str, Any]] = None


class TransactionRecord(BaseModel):
    """Одна единица Undo/Redo (ручная правка или целый запуск AI-агента)."""

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    label: str
    layer: AnnotationLayer = "user"
    timestamp: str = Field(default_factory=_utc_now_iso)
    ops: List[_MutationOp] = Field(default_factory=list)


def _resolve_layers(
    layers: Dict[str, LayeredValue],
    *,
    hidden_layers: Iterable[str] = (),
    verbosity: Optional[CommentVerbosity] = None,
) -> Tuple[Optional[LayeredValue], Optional[AnnotationLayer]]:
    """Возвращает (победивший LayeredValue, слой) по приоритету user > imported > ai > auto."""
    hidden = set(hidden_layers) if hidden_layers else set()
    for layer_name in LAYER_PRIORITY:
        if layer_name in hidden:
            continue
        lv = layers.get(layer_name)
        if lv is not None and lv.value != "":
            if verbosity == "compact" and getattr(lv, "verbosity", "compact") == "verbose":
                continue
            return lv, layer_name
    return None, None


_VOLATILE_KEYS = frozenset({"updated_at", "created_at"})


def _without_timestamps(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _without_timestamps(v) for k, v in value.items() if k not in _VOLATILE_KEYS}
    if isinstance(value, list):
        return [_without_timestamps(v) for v in value]
    return value


def _compact_ops(ops: List[_MutationOp]) -> List[_MutationOp]:
    """Объединяет повторные изменения одного объекта внутри транзакции.

    Повторный автоанализ сначала удаляет слой и затем добавляет те же записи;
    без сжатия каждая такая пара раздувает историю Undo и analysis_db.json.
    Изменения, отличающиеся только временными метками, отбрасываются.
    """
    merged: Dict[Tuple[str, str], _MutationOp] = {}
    for op in ops:
        key = (op.collection, op.item_key)
        first = merged.get(key)
        if first is None:
            merged[key] = op
        else:
            merged[key] = first.model_copy(update={"after": op.after})
    return [
        op for op in merged.values()
        if _without_timestamps(op.before) != _without_timestamps(op.after)
    ]


class _TransactionContext:
    def __init__(self, db: "AnalysisDB", label: str, layer: AnnotationLayer = "user"):
        self._db = db
        self._label = label
        self._layer = layer

    def __enter__(self) -> str:
        return self._db.begin_transaction(self._label, layer=self._layer)

    def __exit__(self, exc_type, _exc, _tb) -> Literal[False]:
        if exc_type is not None:
            self._db.rollback_transaction()
        else:
            self._db.commit_transaction()
        return False


class AnalysisDB:
    """Персистентная база знаний о прошивке для IDE и внутреннего AI-агента."""

    def __init__(
        self,
        mcu_type: str = "atmega328p",
        architecture: str = "avr",
        firmware_sha256: str = "",
        max_history: int = DEFAULT_MAX_HISTORY,
    ):
        self.schema_version = SCHEMA_VERSION
        self.mcu_type = mcu_type
        self.architecture = architecture
        self.firmware_sha256 = firmware_sha256
        self.max_history = max(10, int(max_history))

        self.functions: Dict[str, FunctionRecord] = {}    # key = address_hex
        self.symbols: Dict[str, SymbolAnnotation] = {}    # key = f"func:{addr}" | f"var:{scope}:{reg}" | ...
        self.comments: Dict[str, CommentEntry] = {}       # key = f"{addr}:{kind}"
        self.findings: Dict[str, FindingRecord] = {}      # key = finding.id
        self.data_types: Dict[str, DataTypeRecord] = {}   # key = type name
        self.regions: Dict[str, MemoryRegion] = {}        # key = region name
        self.xrefs: Dict[str, List[Dict[str, Any]]] = {}  # key = target address_hex
        self.bookmarks: List[str] = []                    # отсортированные address_hex

        self._undo_stack: List[TransactionRecord] = []
        self._redo_stack: List[TransactionRecord] = []
        self._active_tx: Optional[TransactionRecord] = None
        self._active_tx_depth: int = 0

    # ------------------------------------------------------------------
    # Транзакции и Undo / Redo
    # ------------------------------------------------------------------

    def transaction(self, label: str, layer: AnnotationLayer = "user") -> _TransactionContext:
        return _TransactionContext(self, label=label, layer=layer)

    def begin_transaction(self, label: str, layer: AnnotationLayer = "user") -> str:
        _validate_layer(layer)
        if self._active_tx is None:
            self._active_tx = TransactionRecord(label=label, layer=layer)
            self._active_tx_depth = 1
        else:
            self._active_tx_depth += 1
        return self._active_tx.id

    def commit_transaction(self) -> Optional[TransactionRecord]:
        if self._active_tx is None:
            return None
        self._active_tx_depth -= 1
        if self._active_tx_depth > 0:
            return None
        tx = self._active_tx
        self._active_tx = None
        tx.ops = _compact_ops(tx.ops)
        if tx.ops:
            self._undo_stack.append(tx)
            if len(self._undo_stack) > self.max_history:
                self._undo_stack = self._undo_stack[-self.max_history :]
            self._redo_stack.clear()
            return tx
        return None

    def rollback_transaction(self) -> None:
        if self._active_tx is None:
            return
        tx = self._active_tx
        self._active_tx = None
        self._active_tx_depth = 0
        for op in reversed(tx.ops):
            self._apply_raw(op.collection, op.item_key, op.before)

    @property
    def can_undo(self) -> bool:
        return bool(self._undo_stack)

    @property
    def can_redo(self) -> bool:
        return bool(self._redo_stack)

    def history_summary(self, limit: int = 20) -> List[Dict[str, Any]]:
        return [
            {
                "id": tx.id,
                "label": tx.label,
                "layer": tx.layer,
                "timestamp": tx.timestamp,
                "ops_count": len(tx.ops),
            }
            for tx in reversed(self._undo_stack[-limit:])
        ]

    def undo(self) -> Optional[Dict[str, Any]]:
        """Откатывает последнюю завершённую транзакцию (в т.ч. целый запуск AI-агента)."""
        if self._active_tx is not None:
            raise RuntimeError("Нельзя выполнить undo() внутри незавершённой транзакции.")
        if not self._undo_stack:
            return None
        tx = self._undo_stack.pop()
        for op in reversed(tx.ops):
            self._apply_raw(op.collection, op.item_key, op.before)
        self._redo_stack.append(tx)
        return {"id": tx.id, "label": tx.label, "ops_count": len(tx.ops)}

    def redo(self) -> Optional[Dict[str, Any]]:
        """Повторяет последнюю отменённую транзакцию."""
        if self._active_tx is not None:
            raise RuntimeError("Нельзя выполнить redo() внутри незавершённой транзакции.")
        if not self._redo_stack:
            return None
        tx = self._redo_stack.pop()
        for op in tx.ops:
            self._apply_raw(op.collection, op.item_key, op.after)
        self._undo_stack.append(tx)
        return {"id": tx.id, "label": tx.label, "ops_count": len(tx.ops)}

    def _get_collection_and_model(self, collection: str):
        mapping = {
            "functions": (self.functions, FunctionRecord),
            "symbols": (self.symbols, SymbolAnnotation),
            "comments": (self.comments, CommentEntry),
            "findings": (self.findings, FindingRecord),
            "data_types": (self.data_types, DataTypeRecord),
            "regions": (self.regions, MemoryRegion),
        }
        return mapping[collection]

    def _apply_raw(self, collection: str, key: str, payload: Optional[Dict[str, Any]]) -> None:
        store, model_cls = self._get_collection_and_model(collection)
        if payload is None:
            store.pop(key, None)
        else:
            store[key] = model_cls.model_validate(copy.deepcopy(payload))

    def _mutate(
        self,
        collection: Literal["functions", "symbols", "comments", "findings", "data_types", "regions"],
        key: str,
        new_obj: Optional[BaseModel],
        label: str,
        layer: AnnotationLayer = "user",
    ) -> bool:
        store, _ = self._get_collection_and_model(collection)
        old_obj = store.get(key)
        before = old_obj.model_dump() if old_obj is not None else None
        after = new_obj.model_dump() if new_obj is not None else None
        if before == after:
            return False

        self._apply_raw(collection, key, after)
        op = _MutationOp(collection=collection, item_key=key, before=before, after=after)

        if self._active_tx is not None:
            self._active_tx.ops.append(op)
        else:
            tx = TransactionRecord(label=label, layer=layer, ops=[op])
            self._undo_stack.append(tx)
            if len(self._undo_stack) > self.max_history:
                self._undo_stack = self._undo_stack[-self.max_history :]
            self._redo_stack.clear()
        return True

    # ------------------------------------------------------------------
    # Синхронизация из дизассемблирования и старого AIOrchestrator
    # ------------------------------------------------------------------

    def sync_from_disassembly(
        self,
        disasm_meta: Dict[str, Any],
        mcu_type: Optional[str] = None,
        architecture: Optional[str] = None,
        firmware_sha256: Optional[str] = None,
        record_history: bool = False,
    ) -> int:
        """
        Обновляет таблицу функций и сегментов из результата `backend.disassemble()`.
        Существующие слои аннотаций (`user` / `imported` / `ai`) полностью сохраняются.
        """
        if mcu_type:
            self.mcu_type = mcu_type
        if architecture:
            self.architecture = architecture
        if firmware_sha256 is not None:
            self.firmware_sha256 = firmware_sha256

        count = 0
        for idx, seg in enumerate(disasm_meta.get("segments") or []):
            if not isinstance(seg, dict) or "start" not in seg or "end" not in seg:
                continue
            rname = str(seg.get("name") or f".seg_{idx}")
            reg = MemoryRegion(
                name=rname,
                start=int(seg["start"]),
                end=int(seg["end"]),
                kind=str(seg.get("kind") or "code"),
            )
            if record_history:
                self._mutate("regions", rname, reg, f"sync region {rname}", "imported")
            else:
                self.regions[rname] = reg

        def _upsert_func(addr_raw: Any, name: str, callers: list, callees: list, is_entry: bool) -> None:
            nonlocal count
            try:
                addr_int, addr_hex = normalize_address(addr_raw)
            except ValueError:
                return
            existing = self.functions.get(addr_hex)
            if existing is not None:
                updated = existing.model_copy(
                    update={
                        # старые дизассемблеры называли общий обработчик именем свободного вектора
                        "original_name": name if name == "__bad_interrupt" and existing.original_name.startswith("ISR_")
                        else existing.original_name or name,
                        "callers": list(callers) if callers else existing.callers,
                        "callees": list(callees) if callees else existing.callees,
                        "is_entry": existing.is_entry or is_entry,
                    }
                )
            else:
                updated = FunctionRecord(
                    address=addr_int,
                    address_hex=addr_hex,
                    original_name=name,
                    callers=[str(c) for c in callers],
                    callees=[str(c) for c in callees],
                    is_entry=is_entry,
                )
            if record_history:
                self._mutate("functions", addr_hex, updated, f"sync func {name}", "imported")
            else:
                self.functions[addr_hex] = updated
            count += 1

        for ep in disasm_meta.get("entry_points") or []:
            if isinstance(ep, dict) and ep.get("name") and ("address" in ep or "address_hex" in ep):
                _upsert_func(ep.get("address", ep.get("address_hex")), str(ep["name"]), [], [], True)

        for fn in disasm_meta.get("functions") or []:
            if isinstance(fn, dict) and fn.get("name") and ("address" in fn or "address_hex" in fn):
                _upsert_func(
                    fn.get("address", fn.get("address_hex")),
                    str(fn["name"]),
                    fn.get("callers") or [],
                    fn.get("callees") or [],
                    False,
                )

        return count

    def import_orchestrator_annotations(
        self,
        annotated_functions: Iterable[Dict[str, Any]],
        author: str = "AIOrchestrator",
    ) -> Dict[str, int]:
        """Импортирует результаты `AIOrchestrator.full_ai_pipeline()` в слой 'ai' одной транзакцией."""
        renamed = 0
        vars_added = 0
        findings_added = 0
        summaries = 0

        with self.transaction("Import AI reconstruction annotations", layer="ai"):
            for entry in annotated_functions:
                if not isinstance(entry, dict):
                    continue
                analysis = entry.get("analysis")
                if not isinstance(analysis, dict) or "error" in analysis:
                    continue
                orig_name = str(entry.get("original_name") or "")
                addr_raw = entry.get("address") or ""
                fn = self.find_function(addr_raw) or self.find_function(orig_name)
                if fn is None and addr_raw:
                    try:
                        addr_int, addr_hex = normalize_address(addr_raw)
                        fn = FunctionRecord(address=addr_int, address_hex=addr_hex, original_name=orig_name or addr_hex)
                        self._mutate("functions", addr_hex, fn, f"add func {orig_name}", "ai")
                    except ValueError:
                        continue
                if fn is None:
                    continue

                sugg = str(analysis.get("suggested_name") or "").strip()
                if sugg and is_valid_identifier(sugg) and sugg != fn.original_name:
                    res = self.set_function_name(fn.address_hex, sugg, layer="ai", author=author)
                    if res["changed"]:
                        renamed += 1

                summary = str(analysis.get("summary") or "").strip()
                if summary:
                    self.set_function_summary(fn.address_hex, summary, layer="ai", author=author)
                    summaries += 1

                for var in analysis.get("variables") or []:
                    if not isinstance(var, dict):
                        continue
                    reg = str(var.get("register_or_address") or "").strip()
                    vname = str(var.get("inferred_name") or "").strip()
                    if reg and vname and is_valid_identifier(vname):
                        vr = self.set_variable_name(
                            reg,
                            vname,
                            scope=fn.original_name,
                            var_type=str(var.get("type") or ""),
                            rationale=str(var.get("purpose") or ""),
                            layer="ai",
                            author=author,
                        )
                        if vr["changed"]:
                            vars_added += 1

                for bug in analysis.get("vulnerabilities_and_bugs") or []:
                    if not isinstance(bug, dict):
                        continue
                    desc = str(bug.get("description") or "").strip()
                    if not desc:
                        continue
                    sev = str(bug.get("severity") or "INFO").upper()
                    if sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                        sev = "INFO"
                    self.add_finding(
                        address=str(bug.get("line_or_address") or fn.address_hex),
                        severity=sev,  # type: ignore[arg-type]
                        category=str(bug.get("type") or "general"),
                        description=desc,
                        layer="ai",
                    )
                    findings_added += 1

        return {
            "renamed": renamed,
            "variables": vars_added,
            "summaries": summaries,
            "findings": findings_added,
        }

    # ------------------------------------------------------------------
    # Запросы и разрешение имён/аннотаций
    # ------------------------------------------------------------------

    def find_function(self, identifier: int | str) -> Optional[FunctionRecord]:
        """Ищет функцию по адресу, исходному имени или текущему переименованному имени."""
        if identifier is None or identifier == "":
            return None
        try:
            _, addr_hex = normalize_address(identifier)
            if addr_hex in self.functions:
                return self.functions[addr_hex]
        except ValueError:
            pass

        needle = str(identifier).strip()
        if not needle:
            return None
        for fn in self.functions.values():
            if fn.original_name == needle:
                return fn
            if self.resolve_function_name(fn.address_hex)["name"] == needle:
                return fn
        return None

    def resolve_function_name(
        self,
        address: int | str,
        *,
        hidden_layers: Iterable[str] = (),
    ) -> Dict[str, Any]:
        _, addr_hex = normalize_address(address)
        fn = self.functions.get(addr_hex)
        orig = fn.original_name if fn else f"sub_{addr_hex[2:].lower()}"
        sym = self.symbols.get(f"func:{addr_hex}")
        if sym is None:
            return {
                "address": addr_hex,
                "original_name": orig,
                "name": orig,
                "layer": "original",
                "shadowed_ai": None,
            }
        winner, w_layer = _resolve_layers(sym.layers, hidden_layers=hidden_layers)
        ai_lv = sym.layers.get("ai")
        shadowed_ai = ai_lv.value if (ai_lv and w_layer != "ai" and ai_lv.value != (winner.value if winner else orig)) else None
        return {
            "address": addr_hex,
            "original_name": sym.original_name or orig,
            "name": winner.value if winner else orig,
            "layer": w_layer or "original",
            "shadowed_ai": shadowed_ai,
        }

    def resolve_symbol(
        self,
        key: str,
        *,
        hidden_layers: Iterable[str] = (),
    ) -> Optional[Dict[str, Any]]:
        sym = self.symbols.get(key)
        if sym is None:
            return None
        winner, w_layer = _resolve_layers(sym.layers, hidden_layers=hidden_layers)
        ai_lv = sym.layers.get("ai")
        shadowed_ai = ai_lv.value if (ai_lv and w_layer != "ai" and winner and ai_lv.value != winner.value) else None
        return {
            "key": sym.key,
            "kind": sym.kind,
            "original_name": sym.original_name,
            "address": sym.address_hex,
            "scope": sym.scope,
            "var_type": sym.var_type,
            "name": winner.value if winner else sym.original_name,
            "layer": w_layer or "original",
            "shadowed_ai": shadowed_ai,
            "layers": {k: v.model_dump() for k, v in sym.layers.items()},
        }

    def resolve_comment(
        self,
        address: int | str,
        kind: CommentKind = "eol",
        *,
        verbosity: Optional[CommentVerbosity] = None,
        hidden_layers: Iterable[str] = (),
    ) -> Optional[Dict[str, Any]]:
        _, addr_hex = normalize_address(address)
        entry = self.comments.get(f"{addr_hex}:{kind}")
        if entry is None:
            return None
        winner, w_layer = _resolve_layers(entry.layers, hidden_layers=hidden_layers, verbosity=verbosity)
        if winner is None:
            return None
        return {
            "address": addr_hex,
            "kind": kind,
            "text": winner.value,
            "layer": w_layer,
            "verbosity": getattr(winner, "verbosity", "compact"),
            "layers": {k: v.model_dump() for k, v in entry.layers.items()},
        }

    def list_resolved_symbols(self) -> List[Dict[str, Any]]:
        out = []
        for key in sorted(self.symbols):
            r = self.resolve_symbol(key)
            if r is not None:
                out.append(r)
        return out

    def resolve_function_prototype(
        self,
        address: int | str,
        *,
        hidden_layers: Iterable[str] = (),
    ) -> Optional[Dict[str, Any]]:
        """Возвращает эффективный прототип функции и его слой (или None)."""
        _, addr_hex = normalize_address(address)
        fn = self.functions.get(addr_hex)
        if fn is None:
            return None
        winner, w_layer = _resolve_layers(fn.prototype_layers, hidden_layers=hidden_layers)
        if winner is None:
            return None
        return {
            "address": addr_hex,
            "prototype": winner.value,
            "layer": w_layer,
        }

    def list_resolved_types(self, *, hidden_layers: Iterable[str] = ()) -> List[Dict[str, Any]]:
        """Возвращает список эффективных определений типов/структур с учётом приоритета слоёв."""
        out: List[Dict[str, Any]] = []
        for name in sorted(self.data_types.keys()):
            rec = self.data_types[name]
            winner, w_layer = _resolve_layers(rec.layers, hidden_layers=hidden_layers)
            if winner is None:
                continue
            out.append({
                "name": rec.name,
                "definition": winner.value,
                "layer": w_layer,
                "rationale": winner.rationale,
            })
        return out

    def list_findings(self, status: Optional[FindingStatus] = None) -> List[Dict[str, Any]]:
        items = list(self.findings.values())
        if status is not None:
            items = [f for f in items if f.status == status]
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        items.sort(key=lambda f: (order.get(f.severity, 9), f.address, f.id))
        return [f.model_dump() for f in items]

    # ------------------------------------------------------------------
    # Мутации (с сохранением приоритета слоёв)
    # ------------------------------------------------------------------

    def set_function_name(
        self,
        address: int | str,
        new_name: str,
        *,
        layer: AnnotationLayer = "user",
        author: str = "",
        rationale: str = "",
        confidence: Optional[float] = None,
    ) -> Dict[str, Any]:
        _validate_layer(layer)
        clean = str(new_name).strip()
        if not is_valid_identifier(clean):
            raise ValueError(
                f"Недопустимое имя функции {new_name!r}. "
                "Используйте идентификатор [A-Za-z_][A-Za-z0-9_]* (не ключевое слово C и не регистр)."
            )
        addr_int, addr_hex = normalize_address(address)
        fn = self.functions.get(addr_hex)
        orig = fn.original_name if fn else f"sub_{addr_int:04x}"
        sym_key = f"func:{addr_hex}"

        existing = self.symbols.get(sym_key)
        sym = existing.model_copy(deep=True) if existing else SymbolAnnotation(
            key=sym_key, kind="function", original_name=orig, address_hex=addr_hex
        )
        sym.layers[layer] = LayeredValue(
            value=clean,
            layer=layer,
            author=author or layer,
            confidence=confidence,
            rationale=rationale,
        )
        changed = self._mutate("symbols", sym_key, sym, f"Rename {orig} -> {clean} [{layer}]", layer)
        resolved = self.resolve_function_name(addr_hex)
        shadowed_by = resolved["layer"] if resolved["layer"] != layer and resolved["layer"] != "original" else None
        return {
            "changed": changed,
            "key": sym_key,
            "address": addr_hex,
            "original_name": orig,
            "applied_layer": layer,
            "proposed_value": clean,
            "effective_value": resolved["name"],
            "effective_layer": resolved["layer"],
            "shadowed_by": shadowed_by,
        }

    def set_variable_name(
        self,
        address_or_reg: str,
        new_name: str,
        *,
        scope: str = "",
        kind: SymbolKind = "variable",
        var_type: str = "",
        layer: AnnotationLayer = "user",
        author: str = "",
        rationale: str = "",
        confidence: Optional[float] = None,
    ) -> Dict[str, Any]:
        _validate_layer(layer)
        clean = str(new_name).strip()
        if not is_valid_identifier(clean):
            raise ValueError(f"Недопустимое имя переменной/символа: {new_name!r}.")
        raw_target = str(address_or_reg).strip()
        if not raw_target:
            raise ValueError("Необходимо указать регистр или адрес переменной.")

        addr_hex = ""
        norm_target = raw_target
        try:
            _, addr_hex = normalize_address(raw_target)
            norm_target = addr_hex
        except ValueError:
            pass

        clean_scope = str(scope).strip()
        sym_key = f"{kind}:{clean_scope}:{norm_target}" if clean_scope else f"{kind}:{norm_target}"

        existing = self.symbols.get(sym_key)
        sym = existing.model_copy(deep=True) if existing else SymbolAnnotation(
            key=sym_key,
            kind=kind,
            original_name=norm_target,
            address_hex=addr_hex,
            scope=clean_scope,
            var_type=var_type.strip(),
        )
        if var_type.strip():
            sym.var_type = var_type.strip()
        sym.layers[layer] = LayeredValue(
            value=clean,
            layer=layer,
            author=author or layer,
            confidence=confidence,
            rationale=rationale,
        )
        changed = self._mutate("symbols", sym_key, sym, f"Rename {norm_target} -> {clean} [{layer}]", layer)
        resolved = self.resolve_symbol(sym_key)
        assert resolved is not None
        shadowed_by = resolved["layer"] if resolved["layer"] != layer and resolved["layer"] != "original" else None
        return {
            "changed": changed,
            "key": sym_key,
            "original_name": norm_target,
            "applied_layer": layer,
            "proposed_value": clean,
            "effective_value": resolved["name"],
            "effective_layer": resolved["layer"],
            "shadowed_by": shadowed_by,
        }

    def set_comment(
        self,
        address: int | str,
        text: str,
        *,
        kind: CommentKind = "eol",
        layer: AnnotationLayer = "user",
        author: str = "",
        rationale: str = "",
        verbosity: CommentVerbosity = "compact",
    ) -> Dict[str, Any]:
        _validate_layer(layer)
        if kind not in ("eol", "pre", "post", "function", "detail"):
            raise ValueError(f"Недопустимый тип комментария: {kind!r}")
        if verbosity not in ("compact", "verbose"):
            raise ValueError(f"Недопустимый уровень подробности: {verbosity!r}")
        addr_int, addr_hex = normalize_address(address)
        cleaned = _sanitize_comment_text(text, multiline=(kind != "eol"))
        if not cleaned:
            raise ValueError("Текст комментария не может быть пустым.")

        ckey = f"{addr_hex}:{kind}"
        existing = self.comments.get(ckey)
        entry = existing.model_copy(deep=True) if existing else CommentEntry(
            key=ckey, address=addr_int, address_hex=addr_hex, kind=kind
        )
        entry.layers[layer] = LayeredValue(
            value=cleaned,
            layer=layer,
            author=author or layer,
            rationale=rationale,
            verbosity=verbosity,
        )
        changed = self._mutate("comments", ckey, entry, f"Comment {addr_hex} ({kind}) [{layer}]", layer)
        resolved = self.resolve_comment(addr_hex, kind)
        assert resolved is not None
        shadowed_by = resolved["layer"] if resolved["layer"] != layer else None
        return {
            "changed": changed,
            "key": ckey,
            "address": addr_hex,
            "kind": kind,
            "applied_layer": layer,
            "effective_text": resolved["text"],
            "effective_layer": resolved["layer"],
            "shadowed_by": shadowed_by,
        }

    def delete_comment(
        self,
        address: int | str,
        *,
        kind: CommentKind = "eol",
        layer: AnnotationLayer = "user",
    ) -> bool:
        """Удаляет комментарий указанного слоя на адресе (если слоёв не осталось — удаляет запись)."""
        _validate_layer(layer)
        _, addr_hex = normalize_address(address)
        ckey = f"{addr_hex}:{kind}"
        existing = self.comments.get(ckey)
        if existing is None or layer not in existing.layers:
            return False
        updated = existing.model_copy(deep=True)
        updated.layers.pop(layer, None)
        new_obj = updated if updated.layers else None
        return self._mutate("comments", ckey, new_obj, f"Delete comment {addr_hex} ({kind}) [{layer}]", layer)

    def set_function_summary(
        self,
        address: int | str,
        summary: str,
        *,
        prototype: str = "",
        tags: Optional[Iterable[str]] = None,
        layer: AnnotationLayer = "user",
        author: str = "",
    ) -> Dict[str, Any]:
        _validate_layer(layer)
        addr_int, addr_hex = normalize_address(address)
        existing = self.functions.get(addr_hex)
        fn = existing.model_copy(deep=True) if existing else FunctionRecord(
            address=addr_int, address_hex=addr_hex, original_name=f"sub_{addr_int:04x}"
        )
        clean_sum = _sanitize_comment_text(summary, multiline=True)
        if clean_sum:
            fn.summary_layers[layer] = LayeredValue(value=clean_sum, layer=layer, author=author or layer)
        if prototype.strip():
            clean_proto = _sanitize_comment_text(prototype, multiline=False)
            fn.prototype_layers[layer] = LayeredValue(value=clean_proto, layer=layer, author=author or layer)
        if tags is not None:
            merged = list(fn.tags)
            for t in tags:
                ct = re.sub(r"[^a-zA-Z0-9_-]", "", str(t).strip().lower())
                if ct and ct not in merged:
                    merged.append(ct)
            fn.tags = merged[:20]

        changed = self._mutate("functions", addr_hex, fn, f"Update summary {addr_hex} [{layer}]", layer)
        w_sum, sum_layer = _resolve_layers(fn.summary_layers)
        w_proto, _ = _resolve_layers(fn.prototype_layers)
        return {
            "changed": changed,
            "address": addr_hex,
            "effective_summary": w_sum.value if w_sum else "",
            "summary_layer": sum_layer,
            "effective_prototype": w_proto.value if w_proto else "",
            "tags": list(fn.tags),
        }

    def add_finding(
        self,
        address: str,
        severity: FindingSeverity,
        category: str,
        description: str,
        *,
        layer: AnnotationLayer = "ai",
    ) -> Dict[str, Any]:
        _validate_layer(layer)
        sev = str(severity).upper()
        if sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            raise ValueError(f"Недопустимая критичность: {severity!r}")
        desc = _sanitize_comment_text(description, multiline=True)
        if not desc:
            raise ValueError("Описание находки не может быть пустым.")
        cat = re.sub(r"[^a-zA-Z0-9_-]", "_", str(category or "general").strip().lower()) or "general"

        addr_str = str(address).strip()
        try:
            _, addr_str = normalize_address(addr_str)
        except ValueError:
            pass

        # Дедупликация по (address, category, description, layer)
        for existing in self.findings.values():
            if (
                existing.address == addr_str
                and existing.category == cat
                and existing.description == desc
                and existing.layer == layer
            ):
                return {"changed": False, "finding": existing.model_dump()}

        # Стабильный идентификатор: повторный анализ не плодит новые записи в истории.
        digest = hashlib.sha1("\x00".join((addr_str, cat, desc, layer)).encode("utf-8")).hexdigest()
        fid = f"f_{digest[:12]}"
        rec = FindingRecord(
            id=fid,
            address=addr_str,
            severity=sev,  # type: ignore[arg-type]
            category=cat,
            description=desc,
            layer=layer,
        )
        changed = self._mutate("findings", fid, rec, f"Add finding {sev} @ {addr_str}", layer)
        return {"changed": changed, "finding": rec.model_dump()}

    def define_type(
        self,
        name: str,
        definition: str,
        *,
        layer: AnnotationLayer = "user",
        author: str = "",
        rationale: str = "",
    ) -> Dict[str, Any]:
        _validate_layer(layer)
        clean_name = str(name).strip()
        if not is_valid_identifier(clean_name):
            raise ValueError(f"Недопустимое имя типа: {name!r}")
        clean_def = _sanitize_comment_text(definition, multiline=True)
        if not clean_def:
            raise ValueError("Определение типа не может быть пустым.")
        if _DANGEROUS_TYPE_RE.search(clean_def):
            raise ValueError("Директивы #include / #embed / .incbin запрещены в определении типа.")

        existing = self.data_types.get(clean_name)
        rec = existing.model_copy(deep=True) if existing else DataTypeRecord(name=clean_name)
        rec.layers[layer] = LayeredValue(
            value=clean_def,
            layer=layer,
            author=author or layer,
            rationale=rationale,
        )
        changed = self._mutate("data_types", clean_name, rec, f"Define type {clean_name} [{layer}]", layer)
        winner, w_layer = _resolve_layers(rec.layers)
        return {
            "changed": changed,
            "name": clean_name,
            "effective_layer": w_layer,
            "effective_definition": winner.value if winner else clean_def,
            "shadowed_by": w_layer if w_layer != layer else None,
        }

    def clear_layer(self, layer: AnnotationLayer) -> int:
        """Удаляет все записи указанного слоя (удобно для чистого перезапуска 'auto')."""
        _validate_layer(layer)
        removed = 0
        with self.transaction(f"Clear layer [{layer}]", layer=layer):
            for key in list(self.symbols.keys()):
                sym = self.symbols[key]
                if layer in sym.layers:
                    updated = sym.model_copy(deep=True)
                    updated.layers.pop(layer, None)
                    self._mutate("symbols", key, updated if updated.layers else None, f"Clear symbol {key}", layer)
                    removed += 1
            for key in list(self.comments.keys()):
                cmt = self.comments[key]
                if layer in cmt.layers:
                    updated = cmt.model_copy(deep=True)
                    updated.layers.pop(layer, None)
                    self._mutate("comments", key, updated if updated.layers else None, f"Clear comment {key}", layer)
                    removed += 1
            for key in list(self.functions.keys()):
                fn = self.functions[key]
                if layer in fn.summary_layers or layer in fn.prototype_layers:
                    updated = fn.model_copy(deep=True)
                    updated.summary_layers.pop(layer, None)
                    updated.prototype_layers.pop(layer, None)
                    self._mutate("functions", key, updated, f"Clear function meta {key}", layer)
                    removed += 1
            for key in list(self.findings.keys()):
                fnd = self.findings[key]
                if fnd.layer == layer:
                    self._mutate("findings", key, None, f"Clear finding {key}", layer)
                    removed += 1
            for key in list(self.data_types.keys()):
                dt = self.data_types[key]
                if layer in dt.layers:
                    updated = dt.model_copy(deep=True)
                    updated.layers.pop(layer, None)
                    self._mutate("data_types", key, updated if updated.layers else None, f"Clear type {key}", layer)
                    removed += 1
        return removed

    def set_xrefs(self, xrefs_map: Dict[str, List[Dict[str, Any]]]) -> None:
        """Заменяет карту перекрёстных ссылок (target_addr_hex -> список ссылок)."""
        cleaned: Dict[str, List[Dict[str, Any]]] = {}
        for k, items in (xrefs_map or {}).items():
            try:
                _, norm_k = normalize_address(k)
            except Exception:
                norm_k = str(k)
            if items:
                cleaned[norm_k] = [dict(it) for it in items]
        self.xrefs = cleaned

    def get_xrefs(self, address: int | str) -> List[Dict[str, Any]]:
        """Возвращает входящие перекрёстные ссылки на указанный адрес."""
        try:
            _, norm_k = normalize_address(address)
        except Exception:
            norm_k = str(address)
        return [dict(it) for it in self.xrefs.get(norm_k, [])]

    def toggle_bookmark(self, address: int | str) -> bool:
        """Переключает закладку на адресе. Возвращает True, если закладка добавлена."""
        _, addr_hex = normalize_address(address)
        if addr_hex in self.bookmarks:
            self.bookmarks = [b for b in self.bookmarks if b != addr_hex]
            return False
        self.bookmarks = sorted(set(self.bookmarks) | {addr_hex})
        return True

    def has_bookmark(self, address: int | str) -> bool:
        try:
            _, addr_hex = normalize_address(address)
        except Exception:
            return False
        return addr_hex in self.bookmarks

    def list_bookmarks(self) -> List[str]:
        return list(self.bookmarks)

    def promote_symbol(
        self,
        symbol_key: str,
        from_layer: Optional[AnnotationLayer] = None,
        to_layer: AnnotationLayer = "user",
    ) -> Dict[str, Any]:
        """Подтверждает предложение из слоя `from_layer` (по умолчанию первый из ai/auto/imported), копируя в `to_layer`."""
        _validate_layer(to_layer)
        sym = self.symbols.get(symbol_key)
        if sym is None:
            raise KeyError(f"Символ {symbol_key!r} не найден.")
        if from_layer is None:
            chosen: Optional[AnnotationLayer] = None
            for cand in ("ai", "auto", "imported"):
                if cand in sym.layers and cand != to_layer:
                    chosen = cand  # type: ignore[assignment]
                    break
            if chosen is None:
                raise KeyError(f"В символе {symbol_key!r} нет слоя ai/auto/imported для подтверждения.")
            from_layer = chosen
        else:
            _validate_layer(from_layer)
            if from_layer not in sym.layers:
                raise KeyError(f"В символе {symbol_key!r} отсутствует слой {from_layer!r}.")
        src = sym.layers[from_layer]
        updated = sym.model_copy(deep=True)
        updated.layers[to_layer] = LayeredValue(
            value=src.value,
            layer=to_layer,
            author="promoted",
            confidence=src.confidence,
            rationale=src.rationale or f"Promoted from {from_layer}",
        )
        changed = self._mutate("symbols", symbol_key, updated, f"Promote {symbol_key} to {to_layer}", to_layer)
        return {"changed": changed, "symbol": self.resolve_symbol(symbol_key)}

    # ------------------------------------------------------------------
    # Безопасное наложение аннотаций на ASM-листинг
    # ------------------------------------------------------------------

    def render_annotated_asm(
        self,
        raw_asm: str,
        *,
        verbosity: CommentVerbosity = "compact",
        substitute_operands: bool = False,
        hidden_layers: Iterable[str] = (),
        io_register_map: Optional[Dict[int, str]] = None,
        mem_register_map: Optional[Dict[int, str]] = None,
    ) -> str:
        """
        Возвращает отображаемый ASM с добавленными комментариями и заголовками функций
        из активных слоёв (`user > imported > ai > auto`).
        При `substitute_operands=True` визуально заменяет числовые адреса SFR/SRAM и
        метки `sub_XXXX` в операндах на их имена (исходный `firmware.asm` не изменяется).
        """
        if not raw_asm:
            return ""
        hidden = set(hidden_layers) if hidden_layers else set()
        # Быстрые индексы по исходному имени функции и адресу
        name_to_fn: Dict[str, FunctionRecord] = {
            fn.original_name: fn for fn in self.functions.values()
        }
        func_rename_map: Dict[str, str] = {}
        mem_sym_map: Dict[int, str] = dict(mem_register_map or {})
        io_map: Dict[int, str] = dict(io_register_map or {})
        if substitute_operands:
            for fn in self.functions.values():
                rn = self.resolve_function_name(fn.address_hex, hidden_layers=hidden)
                if rn["name"] and rn["name"] != fn.original_name:
                    func_rename_map[fn.original_name] = rn["name"]
            for key, sym in self.symbols.items():
                if sym.kind not in ("global", "variable", "register") or not sym.address_hex:
                    continue
                res_s = self.resolve_symbol(key, hidden_layers=hidden)
                if not res_s or not res_s["name"] or res_s["name"] == sym.original_name:
                    continue
                try:
                    a_int, _ = normalize_address(sym.address_hex)
                except Exception:
                    continue
                # Имена пользовательских/автопеременных в SRAM не перезаписывают регистры SFR
                mem_sym_map.setdefault(a_int, res_s["name"])

        def _apply_operand_subst(line_text: str) -> str:
            if not substitute_operands:
                return line_text
            if ";" in line_text:
                code_part, tail = line_text.split(";", 1)
                tail = ";" + tail
            else:
                code_part, tail = line_text, ""
            m_ins = re.match(r"^(\s*)([A-Za-z][A-Za-z0-9]*)(\s+)(.+?)(\s*)$", code_part)
            if not m_ins:
                return line_text
            indent, mnem, sp, ops, trail = m_ins.groups()
            ml = mnem.lower()
            new_ops = ops
            if ml in ("in", "out", "sbi", "cbi", "sbic", "sbis") and io_map:
                parts = [p.strip() for p in ops.split(",")]
                if ml == "in" and len(parts) == 2:
                    m_num = re.fullmatch(r"0x([0-9a-fA-F]+)|([0-9]+)", parts[1])
                    if m_num:
                        v = int(m_num.group(1), 16) if m_num.group(1) else int(m_num.group(2))
                        if v in io_map:
                            parts[1] = io_map[v]
                            new_ops = ", ".join(parts)
                elif ml in ("out", "sbi", "cbi", "sbic", "sbis") and len(parts) == 2:
                    m_num = re.fullmatch(r"0x([0-9a-fA-F]+)|([0-9]+)", parts[0])
                    if m_num:
                        v = int(m_num.group(1), 16) if m_num.group(1) else int(m_num.group(2))
                        if v in io_map:
                            parts[0] = io_map[v]
                            new_ops = ", ".join(parts)
            elif ml in ("lds", "sts") and mem_sym_map:
                parts = [p.strip() for p in ops.split(",")]
                if ml == "lds" and len(parts) == 2:
                    m_num = re.fullmatch(r"0x([0-9a-fA-F]+)|([0-9]+)", parts[1])
                    if m_num:
                        v = int(m_num.group(1), 16) if m_num.group(1) else int(m_num.group(2))
                        if v in mem_sym_map:
                            parts[1] = mem_sym_map[v]
                            new_ops = ", ".join(parts)
                elif ml == "sts" and len(parts) == 2:
                    m_num = re.fullmatch(r"0x([0-9a-fA-F]+)|([0-9]+)", parts[0])
                    if m_num:
                        v = int(m_num.group(1), 16) if m_num.group(1) else int(m_num.group(2))
                        if v in mem_sym_map:
                            parts[0] = mem_sym_map[v]
                            new_ops = ", ".join(parts)
            elif func_rename_map and (ml in ("call", "rcall", "jmp", "rjmp") or (ml.startswith("br") and ml != "break")):
                new_ops = re.sub(
                    r"\b([A-Za-z_][A-Za-z0-9_]*)\b",
                    lambda m: func_rename_map.get(m.group(1), m.group(1)),
                    ops,
                )
            if new_ops == ops:
                return line_text
            return f"{indent}{mnem}{sp}{new_ops}{trail}{tail}"

        out_lines: List[str] = []
        for line in raw_asm.splitlines():
            m_lbl = _LABEL_LINE_RE.match(line.strip())
            if m_lbl:
                lbl = m_lbl.group(1)
                fn = name_to_fn.get(lbl)
                if fn is not None:
                    res_name = self.resolve_function_name(fn.address_hex, hidden_layers=hidden)
                    w_sum, sum_layer = _resolve_layers(fn.summary_layers, hidden_layers=hidden)
                    w_proto, _ = _resolve_layers(fn.prototype_layers, hidden_layers=hidden)
                    fn_cmt = self.resolve_comment(fn.address_hex, "function", verbosity=verbosity, hidden_layers=hidden)
                    banner: List[str] = []
                    if res_name["name"] != fn.original_name:
                        tag = res_name["layer"].upper()
                        banner.append(f"; [{tag} RENAME] {fn.original_name} -> {res_name['name']}")
                    if w_proto:
                        banner.append(f"; [PROTO] {w_proto.value}")
                    if w_sum:
                        tag = (sum_layer or "AI").upper()
                        for sline in w_sum.value.splitlines():
                            banner.append(f"; [{tag}] {sline}")
                    if fn_cmt:
                        tag = str(fn_cmt["layer"]).upper()
                        for cline in str(fn_cmt["text"]).splitlines():
                            banner.append(f"; [{tag}] {cline}")
                    if fn.tags:
                        banner.append(f"; [TAGS] {', '.join(fn.tags)}")
                    if banner:
                        out_lines.append("; ------------------------------------------------------------------")
                        out_lines.extend(banner)
                    if substitute_operands and res_name["name"] != fn.original_name:
                        out_lines.append(f"{res_name['name']}:  ; orig: {fn.original_name}")
                        continue
                out_lines.append(line)
                continue

            m_addr = _ADDR_COMMENT_RE.search(line)
            if m_addr:
                addr_int = int(m_addr.group(1), 16)
                _, addr_hex = normalize_address(addr_int)
                pre = self.resolve_comment(addr_hex, "pre", verbosity=verbosity, hidden_layers=hidden)
                eol = self.resolve_comment(addr_hex, "eol", verbosity=verbosity, hidden_layers=hidden)
                post = self.resolve_comment(addr_hex, "post", verbosity=verbosity, hidden_layers=hidden)
                detail = (self.resolve_comment(addr_hex, "detail", verbosity=verbosity, hidden_layers=hidden)
                          if verbosity == "verbose" else None)
                disp_line = _apply_operand_subst(line)
                if pre:
                    tag = str(pre["layer"]).upper()
                    for pl in str(pre["text"]).splitlines():
                        out_lines.append(f"    ; [{tag}] {pl}")
                if eol:
                    tag = str(eol["layer"]).upper()
                    out_lines.append(f"{disp_line}  ; [{tag}] {eol['text']}")
                else:
                    out_lines.append(disp_line)
                if post:
                    tag = str(post["layer"]).upper()
                    for pl in str(post["text"]).splitlines():
                        out_lines.append(f"    ; [{tag}] {pl}")
                if detail:
                    tag = str(detail["layer"]).upper()
                    for pl in str(detail["text"]).splitlines():
                        out_lines.append(f"    ; [{tag} DETAIL] {pl}")
                continue

            out_lines.append(_apply_operand_subst(line))

        return "\n".join(out_lines) + ("\n" if raw_asm.endswith("\n") else "")

    def export_renamed_asm(self, raw_asm: str) -> Tuple[str, Dict[str, str]]:
        """
        Безопасно подставляет переименованные имена функций вместо `sub_XXXX`
        (только при отсутствии коллизий с существующими метками и между собой).
        Возвращает `(new_asm, applied_mapping)`.
        """
        existing_labels = {
            m.group(1)
            for ln in raw_asm.splitlines()
            if (m := _LABEL_LINE_RE.match(ln.strip()))
        }
        rename_map: Dict[str, str] = {}
        used_targets = set(existing_labels)

        for fn in sorted(self.functions.values(), key=lambda f: f.address):
            res = self.resolve_function_name(fn.address_hex)
            new_name = res["name"]
            if new_name == fn.original_name:
                continue
            if not is_valid_identifier(new_name):
                continue
            if new_name in used_targets:
                continue
            rename_map[fn.original_name] = new_name
            used_targets.add(new_name)

        if not rename_map:
            return raw_asm, {}

        pattern = re.compile(
            r"\b(" + "|".join(re.escape(k) for k in sorted(rename_map, key=len, reverse=True)) + r")\b"
        )
        out_lines = []
        for line in raw_asm.splitlines():
            if ";" in line:
                code, cmt = line.split(";", 1)
                out_lines.append(pattern.sub(lambda m: rename_map[m.group(1)], code) + ";" + cmt)
            else:
                out_lines.append(pattern.sub(lambda m: rename_map[m.group(1)], line))
        return "\n".join(out_lines) + ("\n" if raw_asm.endswith("\n") else ""), rename_map

    # ------------------------------------------------------------------
    # Сериализация / Атомарное сохранение
    # ------------------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "mcu_type": self.mcu_type,
            "architecture": self.architecture,
            "firmware_sha256": self.firmware_sha256,
            "functions": {k: v.model_dump() for k, v in self.functions.items()},
            "symbols": {k: v.model_dump() for k, v in self.symbols.items()},
            "comments": {k: v.model_dump() for k, v in self.comments.items()},
            "findings": {k: v.model_dump() for k, v in self.findings.items()},
            "data_types": {k: v.model_dump() for k, v in self.data_types.items()},
            "regions": {k: v.model_dump() for k, v in self.regions.items()},
            "xrefs": copy.deepcopy(self.xrefs),
            "bookmarks": list(self.bookmarks),
            "undo_stack": [tx.model_dump() for tx in self._undo_stack],
            "redo_stack": [tx.model_dump() for tx in self._redo_stack],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AnalysisDB":
        if not isinstance(data, dict):
            raise ValueError("Файл analysis_db.json должен содержать JSON-объект.")
        db = cls(
            mcu_type=str(data.get("mcu_type", "atmega328p")),
            architecture=str(data.get("architecture", "avr")),
            firmware_sha256=str(data.get("firmware_sha256", "")),
        )
        for k, v in (data.get("functions") or {}).items():
            db.functions[str(k)] = FunctionRecord.model_validate(v)
        for k, v in (data.get("symbols") or {}).items():
            db.symbols[str(k)] = SymbolAnnotation.model_validate(v)
        for k, v in (data.get("comments") or {}).items():
            db.comments[str(k)] = CommentEntry.model_validate(v)
        for k, v in (data.get("findings") or {}).items():
            db.findings[str(k)] = FindingRecord.model_validate(v)
        for k, v in (data.get("data_types") or {}).items():
            db.data_types[str(k)] = DataTypeRecord.model_validate(v)
        for k, v in (data.get("regions") or {}).items():
            db.regions[str(k)] = MemoryRegion.model_validate(v)
        if isinstance(data.get("xrefs"), dict):
            db.set_xrefs(data["xrefs"])
        if isinstance(data.get("bookmarks"), list):
            db.bookmarks = [str(b) for b in data["bookmarks"] if b]
        db._undo_stack = [TransactionRecord.model_validate(t) for t in (data.get("undo_stack") or [])]
        db._redo_stack = [TransactionRecord.model_validate(t) for t in (data.get("redo_stack") or [])]
        return db

    def save(self, path: str | Path) -> Path:
        """Атомарно сохраняет базу анализа в JSON-файл."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=target.name + ".", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)
            os.replace(tmp_name, target)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return target

    @classmethod
    def load(cls, path: str | Path) -> "AnalysisDB":
        p = Path(path)
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        return cls.from_dict(data)
