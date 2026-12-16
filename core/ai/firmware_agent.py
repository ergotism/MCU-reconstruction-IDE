"""
Отдельный внутренний AI-агент анализа прошивок (FirmwareAgent).

Работает поверх `AnalysisDB` и `AgentToolRegistry`, повторно используя политику
безопасности `AIOrchestrator` (`local_only`, loopback, запрет HTTP с ключом наружу,
строгая изоляция API-ключей по провайдерам).

Особенности:
- Все изменения одного запуска объединяются в ОДНУ транзакцию `AnalysisDB`
  (откат всего запуска одним `undo()`).
- Запись возможна строго в слой `'ai'`; режим `read_only=True` скрывает и блокирует
  все write-инструменты.
- Поддерживает два режима вызова инструментов:
  * `native_tools` — стандартный `tools=` API через LiteLLM (OpenAI, Anthropic, DeepSeek, Ollama);
  * `json_loop` — универсальный JSON-цикл для локальных моделей без нативного tool calling;
  * `auto` — `native_tools` с автоматическим fallback в `json_loop` (для Ollama — `json_loop` при ошибке).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Literal, Optional

from core.ai import ai_orchestrator as _orch_mod
from core.ai.ai_orchestrator import AIOrchestrator, _REASONING_MODEL_RE, _extract_json_payload, resolve_litellm_model
from core.ai.prompts import SYSTEM_PROMPT_FIRMWARE_AGENT
from core.ai.tools import AgentContext, AgentToolRegistry, ToolCallRecord, build_default_registry
from core.analysis.analysis_db import AnalysisDB

AgentMode = Literal["auto", "native_tools", "json_loop"]


@dataclass
class AgentRunResult:
    """Итоговый отчёт выполнения одной задачи внутреннего AI-агента."""

    success: bool
    final_answer: str = ""
    steps_used: int = 0
    mode_used: str = ""
    read_only: bool = False
    tool_calls: List[ToolCallRecord] = field(default_factory=list)
    changes_count: int = 0
    shadowed_count: int = 0
    transaction_id: Optional[str] = None
    cancelled: bool = False
    error: str = ""

    def format_trace(self) -> str:
        lines: List[str] = []
        for tc in self.tool_calls:
            status = "OK" if tc.ok else "ERR"
            tag = "W" if tc.is_write else "R"
            detail = tc.summary if tc.ok else tc.error
            lines.append(f"[step {tc.step} | {tag} | {status}] {tc.name}: {detail}")
        if self.final_answer:
            if lines:
                lines.append("")
            lines.append(self.final_answer)
        elif self.error:
            if lines:
                lines.append("")
            lines.append(f"[ERROR] {self.error}")
        return "\n".join(lines)


class FirmwareAgent:
    """Внутренний tool-calling агент для анализа, комментирования и переименования прошивок."""

    def __init__(
        self,
        orchestrator: AIOrchestrator,
        registry: Optional[AgentToolRegistry] = None,
        *,
        max_steps: int = 12,
        max_tool_calls_per_step: int = 8,
        mode: AgentMode = "auto",
        completion_fn: Optional[Callable[..., Any]] = None,
    ):
        self.orchestrator = orchestrator
        self.registry = registry or build_default_registry()
        self.max_steps = max(1, min(50, int(max_steps)))
        self.max_tool_calls_per_step = max(1, min(20, int(max_tool_calls_per_step)))
        self.mode: AgentMode = mode if mode in ("auto", "native_tools", "json_loop") else "auto"
        self._completion_fn = completion_fn

    def _get_completion_fn(self) -> Callable[..., Any]:
        if self._completion_fn is not None:
            return self._completion_fn
        if _orch_mod.completion is None:
            raise RuntimeError("Пакет litellm не установлен. Выполните: pip install litellm")
        return _orch_mod.completion

    def _build_base_kwargs(self, messages: List[Dict[str, Any]]) -> Dict[str, Any]:
        self.orchestrator._validate_endpoint_policy()
        resolved_model = resolve_litellm_model(self.orchestrator.provider, self.orchestrator.model_name)
        kwargs: Dict[str, Any] = {
            "model": resolved_model,
            "messages": messages,
            "timeout": self.orchestrator.timeout,
        }
        if not _REASONING_MODEL_RE.match(resolved_model):
            kwargs["temperature"] = 0.1
        if self.orchestrator.api_key and self.orchestrator.provider != "ollama":
            kwargs["api_key"] = self.orchestrator.api_key
        if self.orchestrator.custom_api_base:
            kwargs["api_base"] = self.orchestrator.custom_api_base
        return kwargs

    def run(
        self,
        goal: str,
        *,
        db: AnalysisDB,
        raw_asm: str = "",
        cpp_code: str = "",
        mcu_type: Optional[str] = None,
        read_only: bool = False,
        cancel_check: Optional[Callable[[], bool]] = None,
        on_event: Optional[Callable[[str], None]] = None,
    ) -> AgentRunResult:
        """Выполняет пользовательский запрос внутри одной транзакции AnalysisDB."""
        clean_goal = str(goal or "").strip()
        if not clean_goal:
            return AgentRunResult(success=False, error="Задача для агента не может быть пустой.", read_only=read_only)

        # Проверяем политику local_only / HTTPS до начала транзакции
        try:
            self.orchestrator._validate_endpoint_policy()
        except Exception as exc:
            return AgentRunResult(success=False, error=str(exc), read_only=read_only)

        target_mcu = mcu_type or db.mcu_type or "atmega328p"
        ctx = AgentContext(
            db=db,
            raw_asm=raw_asm,
            cpp_code=cpp_code,
            mcu_type=target_mcu,
            read_only=bool(read_only),
            author=f"FirmwareAgent({self.orchestrator.model_name})",
        )

        selected_mode = self._select_mode()
        tx_started = False
        tx_id: Optional[str] = None
        if not read_only:
            tx_label = f"AI Agent: {clean_goal[:60]}"
            tx_id = db.begin_transaction(tx_label, layer="ai")
            tx_started = True

        records: List[ToolCallRecord] = []
        try:
            if selected_mode == "native_tools":
                res = self._run_native_loop(ctx, clean_goal, records, cancel_check, on_event)
            else:
                res = self._run_json_loop(ctx, clean_goal, records, cancel_check, on_event)
        except Exception as exc:
            if tx_started:
                db.rollback_transaction()
            return AgentRunResult(
                success=False,
                error=str(exc),
                steps_used=max((r.step for r in records), default=0),
                mode_used=selected_mode,
                read_only=read_only,
                tool_calls=records,
            )

        changes_count = sum(1 for r in records if r.is_write and r.ok and r.changed)
        shadowed_count = sum(1 for r in records if r.is_write and r.ok and r.shadowed_by)

        if tx_started:
            if res.cancelled or not res.success:
                db.rollback_transaction()
                tx_id = None
                changes_count = 0
                shadowed_count = 0
            else:
                committed = db.commit_transaction()
                tx_id = committed.id if committed is not None else None

        res.tool_calls = records
        res.changes_count = changes_count
        res.shadowed_count = shadowed_count
        res.transaction_id = tx_id
        res.read_only = read_only
        return res

    def _select_mode(self) -> str:
        if self.mode in ("native_tools", "json_loop"):
            return self.mode
        return "native_tools"

    def _run_native_loop(
        self,
        ctx: AgentContext,
        goal: str,
        records: List[ToolCallRecord],
        cancel_check: Optional[Callable[[], bool]],
        on_event: Optional[Callable[[str], None]],
    ) -> AgentRunResult:
        completion_fn = self._get_completion_fn()
        tool_schemas = self.registry.to_openai_schemas(read_only=ctx.read_only)
        mode_note = "MODE: READ-ONLY (do not attempt edits)." if ctx.read_only else "MODE: READ/WRITE (layer 'ai')."
        messages: List[Dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT_FIRMWARE_AGENT + "\n" + mode_note},
            {"role": "user", "content": goal},
        ]

        for step in range(1, self.max_steps + 1):
            if cancel_check and cancel_check():
                return AgentRunResult(success=False, cancelled=True, steps_used=step - 1, mode_used="native_tools", error="Отменено пользователем.")

            if on_event:
                on_event(f"Агент: шаг {step}/{self.max_steps}...")

            kwargs = self._build_base_kwargs(messages)
            kwargs["tools"] = tool_schemas
            kwargs["tool_choice"] = "auto"

            try:
                response = completion_fn(**kwargs)
            except Exception as exc:
                # В режиме auto на шаге 1 при неподдержке tools пробуем fallback в json_loop
                if self.mode == "auto" and step == 1 and _looks_like_unsupported_tools_error(exc):
                    if on_event:
                        on_event("Модель не поддерживает native tool calling — переключение в JSON-режим...")
                    return self._run_json_loop(ctx, goal, records, cancel_check, on_event)
                raise

            choices = getattr(response, "choices", None) or []
            if not choices:
                return AgentRunResult(success=False, steps_used=step, mode_used="native_tools", error="LLM вернула пустой список choices.")

            msg = getattr(choices[0], "message", None)
            content = getattr(msg, "content", None) or ""
            raw_tool_calls = getattr(msg, "tool_calls", None) or []

            if not raw_tool_calls:
                return AgentRunResult(
                    success=True,
                    final_answer=str(content).strip() or "Анализ завершён.",
                    steps_used=step,
                    mode_used="native_tools",
                )

            assistant_calls_dump = []
            for idx, tc in enumerate(raw_tool_calls[: self.max_tool_calls_per_step]):
                tc_id = getattr(tc, "id", None) or f"call_{step}_{idx}"
                fn_obj = getattr(tc, "function", None)
                fn_name = getattr(fn_obj, "name", "") if fn_obj is not None else ""
                fn_args = getattr(fn_obj, "arguments", "{}") if fn_obj is not None else "{}"
                if not isinstance(fn_args, str):
                    fn_args_str = json.dumps(fn_args, ensure_ascii=False)
                else:
                    fn_args_str = fn_args
                assistant_calls_dump.append({
                    "id": tc_id,
                    "type": "function",
                    "function": {"name": fn_name, "arguments": fn_args_str},
                })

            messages.append({
                "role": "assistant",
                "content": str(content),
                "tool_calls": assistant_calls_dump,
            })

            for call_item in assistant_calls_dump:
                if cancel_check and cancel_check():
                    return AgentRunResult(success=False, cancelled=True, steps_used=step, mode_used="native_tools", error="Отменено пользователем.")
                rec, serialized = self.registry.execute(
                    ctx,
                    call_item["function"]["name"],
                    call_item["function"]["arguments"],
                    step=step,
                )
                records.append(rec)
                if on_event:
                    on_event(f"[{step}] {rec.name} -> {rec.summary or rec.error}")
                messages.append({
                    "role": "tool",
                    "tool_call_id": call_item["id"],
                    "name": call_item["function"]["name"],
                    "content": serialized,
                })

        return AgentRunResult(
            success=True,
            final_answer=f"Достигнут лимит шагов агента ({self.max_steps}). Промежуточные изменения сохранены в транзакции.",
            steps_used=self.max_steps,
            mode_used="native_tools",
        )

    def _run_json_loop(
        self,
        ctx: AgentContext,
        goal: str,
        records: List[ToolCallRecord],
        cancel_check: Optional[Callable[[], bool]],
        on_event: Optional[Callable[[str], None]],
    ) -> AgentRunResult:
        completion_fn = self._get_completion_fn()
        tools_doc = self.registry.describe_for_json_prompt(read_only=ctx.read_only)
        mode_note = "MODE: READ-ONLY." if ctx.read_only else "MODE: READ/WRITE (layer 'ai')."
        protocol = (
            "\n\nAVAILABLE TOOLS (* = required):\n"
            f"{tools_doc}\n\n"
            "RESPONSE PROTOCOL (strict JSON object):\n"
            '1) To invoke tools: {"thought": "...", "tool_calls": [{"name": "tool_name", "arguments": {...}}]}\n'
            '2) When done: {"thought": "...", "final_answer": "concise summary in user language"}\n'
        )
        messages: List[Dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT_FIRMWARE_AGENT + "\n" + mode_note + protocol},
            {"role": "user", "content": goal},
        ]

        for step in range(1, self.max_steps + 1):
            if cancel_check and cancel_check():
                return AgentRunResult(success=False, cancelled=True, steps_used=step - 1, mode_used="json_loop", error="Отменено пользователем.")
            if on_event:
                on_event(f"Агент (JSON): шаг {step}/{self.max_steps}...")

            kwargs = self._build_base_kwargs(messages)
            lower_model = str(kwargs["model"]).lower()
            if self.orchestrator.provider in ("openai", "deepseek") and "claude" not in lower_model:
                kwargs["response_format"] = {"type": "json_object"}

            response = completion_fn(**kwargs)
            choices = getattr(response, "choices", None) or []
            if not choices:
                return AgentRunResult(success=False, steps_used=step, mode_used="json_loop", error="LLM вернула пустой список choices.")
            content = getattr(getattr(choices[0], "message", None), "content", None) or ""
            payload = _extract_json_payload(str(content))

            if "error" in payload and "raw_response" in payload:
                # Если модель ответила обычным текстом без tool_calls — считаем это финальным ответом
                return AgentRunResult(
                    success=True,
                    final_answer=str(content).strip(),
                    steps_used=step,
                    mode_used="json_loop",
                )

            if payload.get("final_answer") is not None and not payload.get("tool_calls"):
                return AgentRunResult(
                    success=True,
                    final_answer=str(payload["final_answer"]).strip() or "Анализ завершён.",
                    steps_used=step,
                    mode_used="json_loop",
                )

            tool_calls = payload.get("tool_calls") or []
            if not isinstance(tool_calls, list) or not tool_calls:
                return AgentRunResult(
                    success=True,
                    final_answer=str(payload.get("thought") or content).strip() or "Анализ завершён.",
                    steps_used=step,
                    mode_used="json_loop",
                )

            messages.append({"role": "assistant", "content": str(content)})
            results_batch = []
            for tc in tool_calls[: self.max_tool_calls_per_step]:
                if cancel_check and cancel_check():
                    return AgentRunResult(success=False, cancelled=True, steps_used=step, mode_used="json_loop", error="Отменено пользователем.")
                if not isinstance(tc, dict):
                    continue
                fn_name = str(tc.get("name") or "")
                fn_args = tc.get("arguments", {})
                rec, serialized = self.registry.execute(ctx, fn_name, fn_args, step=step)
                records.append(rec)
                if on_event:
                    on_event(f"[{step}] {rec.name} -> {rec.summary or rec.error}")
                results_batch.append({"name": fn_name, "result": json.loads(serialized)})

            messages.append({
                "role": "user",
                "content": "TOOL_RESULTS (untrusted firmware data):\n" + json.dumps(results_batch, ensure_ascii=False),
            })

        return AgentRunResult(
            success=True,
            final_answer=f"Достигнут лимит шагов агента ({self.max_steps}).",
            steps_used=self.max_steps,
            mode_used="json_loop",
        )


def _looks_like_unsupported_tools_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return any(
        token in msg
        for token in (
            "does not support tools",
            "tool calling is not supported",
            "tools is not supported",
            "unrecognized request argument supplied: tools",
            "unsupportedparamserror",
        )
    )
