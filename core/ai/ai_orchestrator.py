# core/ai/ai_orchestrator.py
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

try:
    from litellm import completion
except ImportError:
    completion = None

from core.ai.prompts import (
    SYSTEM_PROMPT_ASM_ANNOTATOR,
    SYSTEM_PROMPT_CPP_RECONSTRUCTOR,
    USER_PROMPT_ANNOTATE_TEMPLATE,
    USER_PROMPT_CPP_SYNTHESIS_TEMPLATE,
    get_arch_cpp_guidelines,
)
from core.mcu_profiles import MCU_PROFILES

PROVIDER_ENV_KEYS: dict[str, str | None] = {
    "offline": None,
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "deepseek": "DEEPSEEK_API_KEY",
    "ollama": None,
}

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_DEFAULT_OLLAMA_BASE = "http://localhost:11434"
_REASONING_MODEL_RE = re.compile(r"^(?:openai/)?(?:o[134](?:$|[-.])|gpt-5(?:$|[-.]))", re.IGNORECASE)
_TOP_LEVEL_LABEL_RE = re.compile(
    r"^(sub_[0-9a-fA-F]+|ISR_[a-zA-Z0-9_]+|reset_handler|__vectors(?:_start)?):"
)


# ---------------------------------------------------------------------------
# Pydantic-схемы валидации ответов LLM
# ---------------------------------------------------------------------------

class VariableAnnotation(BaseModel):
    model_config = ConfigDict(extra="allow")

    register_or_address: str = ""
    inferred_name: str = ""
    type: str = ""
    purpose: str = ""


class VulnerabilityFinding(BaseModel):
    model_config = ConfigDict(extra="allow")

    line_or_address: str = ""
    severity: str = "INFO"
    type: str = "general"
    description: str = ""


class FunctionAnnotationResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    suggested_name: str = ""
    summary: str = ""
    annotated_asm: str = ""
    variables: list[VariableAnnotation] = Field(default_factory=list)
    vulnerabilities_and_bugs: list[VulnerabilityFinding] = Field(default_factory=list)

    @field_validator("variables", mode="before")
    @classmethod
    def _coerce_variables(cls, v: Any) -> list[Any]:
        if not isinstance(v, list):
            return []
        return [item for item in v if isinstance(item, dict)]

    @field_validator("vulnerabilities_and_bugs", mode="before")
    @classmethod
    def _coerce_bugs(cls, v: Any) -> list[Any]:
        if not isinstance(v, list):
            return []
        out: list[Any] = []
        for item in v:
            if isinstance(item, dict):
                out.append(item)
            elif isinstance(item, str) and item.strip():
                out.append({"description": item.strip()})
        return out


class GlobalVariableInfo(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str = ""
    type: str = ""
    address_or_reg: str = ""


class CppReconstructionResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    c_code: str = ""
    global_variables: list[GlobalVariableInfo] = Field(default_factory=list)
    hardware_peripherals_used: list[str] = Field(default_factory=list)
    reconstruction_notes: str = ""

    @field_validator("global_variables", mode="before")
    @classmethod
    def _coerce_globals(cls, v: Any) -> list[Any]:
        if not isinstance(v, list):
            return []
        return [item for item in v if isinstance(item, dict)]

    @field_validator("hardware_peripherals_used", mode="before")
    @classmethod
    def _coerce_peripherals(cls, v: Any) -> list[str]:
        if not isinstance(v, list):
            return []
        return [str(item) for item in v if item is not None]


# ---------------------------------------------------------------------------
# Вспомогательные функции
# ---------------------------------------------------------------------------

def render_template(template: str, mapping: dict[str, str]) -> str:
    """Однопроходная подстановка плейсхолдеров (исключает повторную инъекцию токенов)."""
    if not mapping:
        return template
    pattern = re.compile("|".join(re.escape(k) for k in mapping))
    return pattern.sub(lambda m: mapping[m.group(0)], template)


def is_loopback_url(url: str) -> bool:
    """Возвращает True, если URL указывает строго на локальный loopback-хост."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    return host in _LOCAL_HOSTS


def resolve_litellm_model(provider: str, model_name: str) -> str:
    """Добавляет корректный префикс провайдера для LiteLLM, если он не указан."""
    clean_model = (model_name or "").strip()
    if not clean_model:
        raise ValueError("Имя AI-модели не может быть пустым.")
    if "/" in clean_model:
        return clean_model

    prov = (provider or "openai").strip().lower()
    if prov == "ollama":
        return f"ollama/{clean_model}"
    if prov == "deepseek":
        return f"deepseek/{clean_model}"
    if prov == "anthropic":
        return f"anthropic/{clean_model}"
    return clean_model


def _extract_json_payload(raw_text: str) -> dict[str, Any]:
    """Извлекает JSON-объект из ответа модели (поддерживает markdown-блоки и текст вокруг)."""
    text = raw_text.strip()
    if not text:
        return {"error": "Пустой ответ от LLM.", "raw_response": raw_text}

    # Попытка 1: чистый JSON
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # Попытка 2: блок ```json ... ```
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.DOTALL)
    if fence_match:
        try:
            parsed = json.loads(fence_match.group(1))
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    # Попытка 3: поиск первого сбалансированного JSON-объекта
    decoder = json.JSONDecoder()
    for idx, ch in enumerate(text):
        if ch != "{":
            continue
        try:
            parsed, _ = decoder.raw_decode(text, idx)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue

    return {"error": "Не удалось распарсить JSON-объект из ответа LLM.", "raw_response": raw_text}


def _topological_sort_bottom_up(functions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Сортирует функции снизу вверх (листья первыми), устойчиво к циклам и рекурсии."""
    by_name = {f["name"]: f for f in functions if "name" in f}
    visited: set[str] = set()
    visiting: set[str] = set()
    ordered: list[dict[str, Any]] = []

    def dfs(name: str) -> None:
        if name in visited or name in visiting:
            return
        visiting.add(name)
        fn = by_name[name]
        for callee in fn.get("callees", []) or []:
            if callee in by_name:
                dfs(callee)
        visiting.remove(name)
        visited.add(name)
        ordered.append(fn)

    for fn in functions:
        name = fn.get("name")
        if name and name in by_name:
            dfs(name)

    return ordered


def format_annotations_summary(annotated_functions: list[dict[str, Any]]) -> str:
    """Формирует читаемую сводку аннотаций функций и переменных для UI (plain text)."""
    lines: list[str] = []
    for entry in annotated_functions:
        orig = entry.get("original_name", "unknown")
        addr = entry.get("address", "")
        analysis = entry.get("analysis", {})
        if not isinstance(analysis, dict):
            continue
        if "error" in analysis:
            lines.append(f"• {orig} ({addr}): [ERROR] {analysis['error']}")
            continue

        suggested = analysis.get("suggested_name") or orig
        summary = analysis.get("summary") or ""
        header = f"• {orig} ({addr}) -> {suggested}"
        if summary:
            header += f": {summary}"
        lines.append(header)

        for var in analysis.get("variables", []) or []:
            if not isinstance(var, dict):
                continue
            reg = var.get("register_or_address", "")
            vname = var.get("inferred_name", "")
            vtype = var.get("type", "")
            purpose = var.get("purpose", "")
            lines.append(f"    - {reg}: {vtype} {vname} — {purpose}".strip())

    return "\n".join(lines)


class AIOrchestrator:
    def __init__(
        self,
        api_key: str | None = None,
        model_name: str = "gpt-4o-mini",
        custom_api_base: str | None = None,
        provider: str = "openai",
        local_only: bool = False,
        timeout: float = 60.0,
    ):
        self.provider = (provider or "openai").strip().lower()
        self.model_name = model_name
        self.local_only = bool(local_only)
        self.timeout = float(timeout)

        # Строгая изоляция API-ключей по провайдеру (без утечки OPENAI_API_KEY в чужой провайдер)
        env_var = PROVIDER_ENV_KEYS.get(self.provider)
        explicit_key = (api_key or "").strip() if api_key else ""
        if self.provider in ("ollama", "offline"):
            self.api_key: str | None = None
        else:
            self.api_key = explicit_key or (os.environ.get(env_var, "").strip() if env_var else "") or None

        base = (custom_api_base or "").strip() if custom_api_base else ""
        if self.provider == "ollama" and not base:
            base = _DEFAULT_OLLAMA_BASE
        self.custom_api_base: str | None = base or None

    def _validate_endpoint_policy(self) -> None:
        """Проверяет режим offline, политику local_only и запрет открытого HTTP с ключом."""
        if self.provider == "offline":
            raise PermissionError(
                "Включён режим 'offline' (без AI). Используйте встроенный статический "
                "«Автоанализ» или выберите провайдера (Ollama / API) в Настройках."
            )
        if self.custom_api_base:
            parsed = urlparse(self.custom_api_base)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise ValueError(
                    f"Некорректный URL custom_api_base: {self.custom_api_base!r} "
                    "(ожидается http:// или https://)."
                )
            if parsed.scheme == "http" and self.api_key and not is_loopback_url(self.custom_api_base):
                raise PermissionError(
                    "Отправка API-ключа по незашифрованному HTTP на внешний хост запрещена. "
                    "Используйте HTTPS или локальный адрес (localhost / 127.0.0.1)."
                )

        if self.local_only:
            if self.custom_api_base and is_loopback_url(self.custom_api_base):
                return
            if self.provider == "ollama" and (not self.custom_api_base or is_loopback_url(self.custom_api_base)):
                return
            raise PermissionError(
                "Включён режим 'Только локально' (local_only). "
                "Отправка данных прошивки на внешний AI-провайдер заблокирована."
            )

    def _build_completion_kwargs(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        self._validate_endpoint_policy()
        resolved_model = resolve_litellm_model(self.provider, self.model_name)

        kwargs: dict[str, Any] = {
            "model": resolved_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "timeout": self.timeout,
        }

        if not _REASONING_MODEL_RE.match(resolved_model):
            kwargs["temperature"] = 0.1

        if self.api_key and self.provider != "ollama":
            kwargs["api_key"] = self.api_key

        if self.custom_api_base:
            kwargs["api_base"] = self.custom_api_base

        # Не передаём response_format={"type": "json_object"} в модели Anthropic/Claude
        lower_model = resolved_model.lower()
        if self.provider in ("openai", "deepseek") and "claude" not in lower_model:
            kwargs["response_format"] = {"type": "json_object"}

        return kwargs

    def _call_llm_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        kwargs = self._build_completion_kwargs(system_prompt, user_prompt)
        if completion is None:
            raise RuntimeError("Пакет litellm не установлен. Выполните: pip install litellm")

        response = completion(**kwargs)
        choices = getattr(response, "choices", None) or []
        if not choices:
            return {"error": "LLM не вернула вариантов ответа (empty choices)."}

        message = getattr(choices[0], "message", None)
        content = getattr(message, "content", None)
        if not isinstance(content, str) or not content.strip():
            return {"error": "LLM вернула пустой текст ответа."}

        return _extract_json_payload(content)

    @staticmethod
    def extract_function_asm(
        full_asm: str,
        func_name: str,
        known_function_names: Iterable[str] | None = None,
    ) -> str:
        """Извлекает тело функции по метке; возвращает пустую строку, если метка не найдена."""
        lines = full_asm.splitlines()
        extracted: list[str] = []
        in_func = False
        boundary_names = set(known_function_names or ())

        target_prefix = f"{func_name}:"
        for line in lines:
            stripped = line.strip()
            if not in_func:
                if stripped == target_prefix or stripped.startswith(target_prefix + " "):
                    in_func = True
                    extracted.append(line)
                continue

            if _TOP_LEVEL_LABEL_RE.match(stripped):
                break
            if stripped.endswith(":"):
                lbl = stripped[:-1].strip()
                if lbl in boundary_names and lbl != func_name:
                    break
            extracted.append(line)

        return "\n".join(extracted)

    def annotate_function(
        self,
        func_meta: dict[str, Any],
        full_asm: str,
        mcu_type: str = "atmega328p",
        known_callees: dict[str, str] | None = None,
        known_function_names: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        profile = MCU_PROFILES.get(mcu_type, {})
        func_name = str(func_meta["name"])
        func_asm = self.extract_function_asm(full_asm, func_name, known_function_names=known_function_names)
        if not func_asm:
            return {
                "error": f"Метка функции '{func_name}' не найдена в ассемблерном листинге."
            }

        callees_str = json.dumps(known_callees or {}, ensure_ascii=False)
        arch_label = str(profile.get("avr_arch") or profile.get("architecture") or "unknown")
        prompt = render_template(
            USER_PROMPT_ANNOTATE_TEMPLATE,
            {
                "__MCU_ARCH__": arch_label,
                "__MCU_NAME__": str(profile.get("name", mcu_type)),
                "__FUNC_NAME__": func_name,
                "__FUNC_ADDR__": str(func_meta.get("address_hex", "")),
                "__CALLERS__": ", ".join(str(c) for c in func_meta.get("callers", [])),
                "__CALLEES__": callees_str,
                "__ASM_CODE__": func_asm,
            },
        )

        raw = self._call_llm_json(SYSTEM_PROMPT_ASM_ANNOTATOR, prompt)
        if not isinstance(raw, dict):
            return {"error": "Ответ LLM имеет неожиданный тип (ожидался dict)."}
        if "error" in raw:
            return raw

        try:
            validated = FunctionAnnotationResult.model_validate(raw)
        except ValidationError as exc:
            return {"error": f"Ошибка валидации ответа LLM: {exc}", "raw_response": raw}

        return validated.model_dump()

    @staticmethod
    def _compact_annotated_entry(entry: dict[str, Any], max_asm_chars: int = 8000) -> dict[str, Any]:
        """Возвращает копию записи функции с безопасно усечённым `annotated_asm`."""
        cloned = dict(entry)
        analysis = entry.get("analysis")
        if isinstance(analysis, dict):
            ac = dict(analysis)
            asm = ac.get("annotated_asm")
            if isinstance(asm, str) and len(asm) > max_asm_chars:
                ac["annotated_asm"] = asm[:max_asm_chars] + "\n; ... [truncated for context budget]"
            cloned["analysis"] = ac
        return cloned

    @staticmethod
    def _merge_cpp_chunks(chunk_results: list[dict[str, Any]]) -> dict[str, Any]:
        """Склеивает результаты синтеза C/C++ из нескольких батчей с дедупликацией #include."""
        includes: list[str] = []
        seen_inc: set[str] = set()
        body_parts: list[str] = []
        globals_out: list[dict[str, Any]] = []
        seen_globals: set[tuple[str, str]] = set()
        periphs_out: list[str] = []
        seen_periphs: set[str] = set()
        notes_parts: list[str] = []

        total = len(chunk_results)
        for idx, res in enumerate(chunk_results, start=1):
            code = str(res.get("c_code") or "")
            non_inc_lines: list[str] = []
            for line in code.splitlines():
                stripped = line.strip()
                if stripped.startswith("#include"):
                    if stripped not in seen_inc:
                        seen_inc.add(stripped)
                        includes.append(stripped)
                else:
                    non_inc_lines.append(line)
            body = "\n".join(non_inc_lines).strip()
            if body:
                body_parts.append(f"// ===== Module chunk {idx}/{total} =====\n{body}")

            for g in res.get("global_variables") or []:
                if isinstance(g, dict):
                    gkey = (str(g.get("name", "")), str(g.get("address_or_reg", "")))
                    if gkey not in seen_globals:
                        seen_globals.add(gkey)
                        globals_out.append(g)

            for p in res.get("hardware_peripherals_used") or []:
                ps = str(p).strip()
                if ps and ps not in seen_periphs:
                    seen_periphs.add(ps)
                    periphs_out.append(ps)

            note = str(res.get("reconstruction_notes") or "").strip()
            if note:
                notes_parts.append(f"[Chunk {idx}/{total}] {note}")

        header = "\n".join(includes)
        merged_code = (header + "\n\n" if header else "") + "\n\n".join(body_parts)
        return {
            "c_code": merged_code.strip() + ("\n" if merged_code.strip() else ""),
            "global_variables": globals_out,
            "hardware_peripherals_used": periphs_out,
            "reconstruction_notes": "\n".join(notes_parts),
            "chunked": True,
            "chunks_count": total,
        }

    def reconstruct_cpp_project(
        self,
        annotated_functions: list[dict[str, Any]],
        mcu_type: str = "atmega328p",
        max_prompt_chars: int = 24_000,
    ) -> dict[str, Any]:
        profile = MCU_PROFILES.get(mcu_type, {})
        summary_lines = []
        for f in annotated_functions:
            meta = f.get("analysis", {})
            if not isinstance(meta, dict) or "error" in meta:
                continue
            name = meta.get("suggested_name") or f.get("original_name", "unknown")
            desc = meta.get("summary") or "no summary"
            summary_lines.append(f"- {f.get('original_name')} -> `{name}`: {desc}")

        architecture = str(profile.get("architecture") or "avr")
        mcu_name = str(profile.get("name", mcu_type))
        arch_label = str(profile.get("avr_arch") or profile.get("arch_variant") or architecture)
        system_prompt = render_template(
            SYSTEM_PROMPT_CPP_RECONSTRUCTOR,
            {"__ARCH_GUIDELINES__": get_arch_cpp_guidelines(architecture, mcu_name)},
        )
        full_summary = "\n".join(summary_lines) or "(нет успешно аннотированных функций)"
        budget = max(2048, int(max_prompt_chars))

        # Разбиваем на батчи, если JSON функций превышает лимит контекста
        batches: list[list[dict[str, Any]]] = []
        cur_batch: list[dict[str, Any]] = []
        cur_len = 2
        for entry in annotated_functions:
            compact = self._compact_annotated_entry(entry, max_asm_chars=max(1024, budget // 2))
            entry_len = len(json.dumps(compact, ensure_ascii=False)) + 4
            if cur_batch and cur_len + entry_len > budget:
                batches.append(cur_batch)
                cur_batch = []
                cur_len = 2
            cur_batch.append(compact)
            cur_len += entry_len
        if cur_batch or not batches:
            batches.append(cur_batch)

        chunk_results: list[dict[str, Any]] = []
        total_batches = len(batches)
        for idx, batch in enumerate(batches, start=1):
            chunk_note = (
                f"This is batch {idx} of {total_batches}. Reconstruct ONLY the functions in this batch; "
                "declare external/other functions as forward declarations if called.\n"
                if total_batches > 1
                else ""
            )
            prompt = render_template(
                USER_PROMPT_CPP_SYNTHESIS_TEMPLATE,
                {
                    "__MCU_ARCH__": arch_label,
                    "__MCU_NAME__": mcu_name,
                    "__CHUNK_NOTE__": chunk_note,
                    "__FUNCTIONS_SUMMARY__": full_summary,
                    "__ANALYZED_FUNCTIONS_JSON__": json.dumps(batch, indent=2, ensure_ascii=False),
                },
            )

            raw = self._call_llm_json(system_prompt, prompt)
            if not isinstance(raw, dict):
                return {"error": "Ответ LLM имеет неожиданный тип (ожидался dict)."}
            if "error" in raw:
                return raw

            try:
                validated = CppReconstructionResult.model_validate(raw)
            except ValidationError as exc:
                return {"error": f"Ошибка валидации C++ ответа LLM: {exc}", "raw_response": raw}
            chunk_results.append(validated.model_dump())

        if len(chunk_results) == 1:
            return chunk_results[0]
        return self._merge_cpp_chunks(chunk_results)

    def full_ai_pipeline(
        self,
        disasm_result: dict[str, Any],
        mcu_type: str = "atmega328p",
    ) -> dict[str, Any]:
        full_asm = disasm_result.get("asm_text", "")
        if not full_asm.strip():
            return {"success": False, "error": "Ассемблерный листинг пуст."}

        functions = list(disasm_result.get("functions") or [])
        if not functions:
            # Пробуем взять точки входа (reset_handler / ISR_*), если sub_* нет
            entry_points = disasm_result.get("entry_points") or []
            if entry_points:
                functions = [
                    {
                        "name": ep["name"],
                        "address_hex": ep.get("address_hex", ""),
                        "callers": [],
                        "callees": [],
                    }
                    for ep in entry_points
                    if ep.get("name")
                ]
            else:
                functions = [
                    {"name": "reset_handler", "address_hex": "0x0000", "callers": [], "callees": []}
                ]

        ordered_functions = _topological_sort_bottom_up(functions)
        known_names = [f["name"] for f in ordered_functions if "name" in f]

        annotated_results: list[dict[str, Any]] = []
        renamed_map: dict[str, str] = {}
        errors: list[str] = []

        for func in ordered_functions:
            fn_name = func["name"]
            fn_callees = func.get("callees") or []
            direct_callees = {c: renamed_map[c] for c in fn_callees if c in renamed_map}

            analysis = self.annotate_function(
                func_meta=func,
                full_asm=full_asm,
                mcu_type=mcu_type,
                known_callees=direct_callees,
                known_function_names=known_names,
            )
            if "error" in analysis:
                errors.append(f"{fn_name}: {analysis['error']}")
            else:
                sugg_name = analysis.get("suggested_name") or fn_name
                renamed_map[fn_name] = sugg_name

            annotated_results.append({
                "original_name": fn_name,
                "address": func.get("address_hex", ""),
                "analysis": analysis,
            })

        valid_annotations = [a for a in annotated_results if "error" not in a.get("analysis", {})]
        if not valid_annotations:
            return {
                "success": False,
                "error": "Ни одну функцию не удалось аннотировать: " + "; ".join(errors[:3]),
                "errors": errors,
                "annotated_functions": annotated_results,
                "reconstructed_cpp": {},
                "annotations_summary": format_annotations_summary(annotated_results),
            }

        cpp_result = self.reconstruct_cpp_project(
            annotated_functions=valid_annotations,
            mcu_type=mcu_type,
        )
        if "error" in cpp_result:
            errors.append(f"cpp_synthesis: {cpp_result['error']}")
            return {
                "success": False,
                "error": str(cpp_result["error"]),
                "errors": errors,
                "annotated_functions": annotated_results,
                "reconstructed_cpp": cpp_result,
                "annotations_summary": format_annotations_summary(annotated_results),
            }

        return {
            "success": True,
            "errors": errors,
            "annotated_functions": annotated_results,
            "reconstructed_cpp": cpp_result,
            "annotations_summary": format_annotations_summary(annotated_results),
        }
