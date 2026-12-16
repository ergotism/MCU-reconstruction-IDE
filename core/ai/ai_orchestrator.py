# core/ai/ai_orchestrator.py
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).parent.parent.parent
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
)
from core.mcu_profiles import MCU_PROFILES


class AIOrchestrator:
    def __init__(
        self,
        api_key: str | None = None,
        model_name: str = "gpt-4o-mini",
        custom_api_base: str | None = None,
    ):
        self.model_name = model_name
        self.api_key = (
            api_key
            or os.environ.get("OPENAI_API_KEY")
            or os.environ.get("ANTHROPIC_API_KEY")
            or os.environ.get("DEEPSEEK_API_KEY")
        )
        self.custom_api_base = custom_api_base

    def _call_llm_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        if completion is None:
            raise RuntimeError("Пакет litellm не установлен. Выполните: pip install litellm")

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

        kwargs: dict[str, Any] = {
            "model": self.model_name,
            "messages": messages,
            "temperature": 0.1,
        }
        if self.api_key:
            kwargs["api_key"] = self.api_key
        if self.custom_api_base:
            kwargs["api_base"] = self.custom_api_base

        if any(m in self.model_name.lower() for m in ["gpt-4", "gpt-3.5", "claude", "deepseek"]):
            kwargs["response_format"] = {"type": "json_object"}

        response = completion(**kwargs)
        raw_text = response.choices[0].message.content.strip()

        if raw_text.startswith("```"):
            raw_text = re.sub(r"^```(?:json)?\s*", "", raw_text)
            raw_text = re.sub(r"\s*```$", "", raw_text)

        try:
            return json.loads(raw_text)
        except json.JSONDecodeError as e:
            return {"error": f"JSON parse error: {e}", "raw_response": raw_text}

    @staticmethod
    def extract_function_asm(full_asm: str, func_name: str) -> str:
        lines = full_asm.splitlines()
        extracted: list[str] = []
        in_func = False

        for line in lines:
            stripped = line.strip()
            if stripped.startswith(f"{func_name}:"):
                in_func = True
                extracted.append(line)
                continue
            if in_func:
                if re.match(r"^(sub_[0-9a-fA-F]+|ISR_[a-zA-Z0-9_]+|reset_handler):", stripped):
                    break
                extracted.append(line)

        return "\n".join(extracted) if extracted else full_asm

    def annotate_function(
        self,
        func_meta: dict,
        full_asm: str,
        mcu_type: str = "atmega328p",
        known_callees: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        profile = MCU_PROFILES.get(mcu_type, {})
        func_asm = self.extract_function_asm(full_asm, func_meta["name"])
        callees_str = json.dumps(known_callees or {}, ensure_ascii=False)

        prompt = USER_PROMPT_ANNOTATE_TEMPLATE
        prompt = prompt.replace("__MCU_ARCH__", str(profile.get("avr_arch", "avr")))
        prompt = prompt.replace("__MCU_NAME__", str(profile.get("name", mcu_type)))
        prompt = prompt.replace("__FUNC_NAME__", str(func_meta["name"]))
        prompt = prompt.replace("__FUNC_ADDR__", str(func_meta.get("address_hex", "")))
        prompt = prompt.replace("__CALLERS__", ", ".join(func_meta.get("callers", [])))
        prompt = prompt.replace("__CALLEES__", callees_str)
        prompt = prompt.replace("__ASM_CODE__", func_asm)

        return self._call_llm_json(SYSTEM_PROMPT_ASM_ANNOTATOR, prompt)

    def reconstruct_cpp_project(
        self,
        annotated_functions: list[dict],
        mcu_type: str = "atmega328p",
    ) -> dict[str, Any]:
        profile = MCU_PROFILES.get(mcu_type, {})

        summary_lines = []
        for f in annotated_functions:
            meta = f.get("analysis", {})
            name = meta.get("suggested_name", f.get("original_name", "unknown"))
            desc = meta.get("summary", "no summary")
            summary_lines.append(f"- {f.get('original_name')} -> `{name}`: {desc}")

        prompt = USER_PROMPT_CPP_SYNTHESIS_TEMPLATE
        prompt = prompt.replace("__MCU_ARCH__", str(profile.get("avr_arch", "avr")))
        prompt = prompt.replace("__MCU_NAME__", str(profile.get("name", mcu_type)))
        prompt = prompt.replace("__FUNCTIONS_SUMMARY__", "\n".join(summary_lines))
        prompt = prompt.replace(
            "__ANALYZED_FUNCTIONS_JSON__",
            json.dumps(annotated_functions, indent=2, ensure_ascii=False),
        )

        return self._call_llm_json(SYSTEM_PROMPT_CPP_RECONSTRUCTOR, prompt)

    def full_ai_pipeline(
        self,
        disasm_result: dict,
        mcu_type: str = "atmega328p",
    ) -> dict[str, Any]:
        full_asm = disasm_result["asm_text"]
        functions = disasm_result.get("functions", [])

        if not functions:
            functions = [{"name": "reset_handler", "address_hex": "0x0000", "callers": []}]

        annotated_results = []
        known_callees_dict: dict[str, str] = {}

        for func in functions:
            analysis = self.annotate_function(
                func_meta=func,
                full_asm=full_asm,
                mcu_type=mcu_type,
                known_callees=known_callees_dict,
            )
            sugg_name = analysis.get("suggested_name", func["name"])
            known_callees_dict[func["name"]] = sugg_name

            annotated_results.append({
                "original_name": func["name"],
                "address": func.get("address_hex", ""),
                "analysis": analysis,
            })

        cpp_result = self.reconstruct_cpp_project(
            annotated_functions=annotated_results,
            mcu_type=mcu_type,
        )

        return {
            "success": True,
            "annotated_functions": annotated_results,
            "reconstructed_cpp": cpp_result,
        }