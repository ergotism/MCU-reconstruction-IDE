# Архитектура этапа 3: внутренний AI-агент и мульти-МК бэкенды

## 1. Разделение двух агентов

```
+-----------------------------------+      +----------------------------------------+
| Внешний агент разработки (в чате) |      | Внутренний FirmwareAgent (внутри IDE)  |
| - правит код IDE, тесты, docs     |      | - core/ai/firmware_agent.py + tools.py |
| - НЕ смешивается с core/ai/       |      | - читает ASM / C++ / MCU_PROFILES      |
+-----------------------------------+      | - пишет ТОЛЬКО в слой "ai" AnalysisDB  |
                                           | - нет доступа к gui/, backup/, shell   |
                                           +----------------------------------------+
```

## 2. База анализа (`AnalysisDB`) и приоритет слоёв

Файл проекта: `<project>/disasm/analysis_db.json` (атомарная запись через temp + `os.replace`).

Приоритет разрешения имён и комментариев:

`user` > `imported` (MAP/SVD/A2L) > `ai` (внутренний агент) > исходное значение (`sub_XXXX`).

- Если `user` уже задал имя, запись агента в слой `ai` сохраняется как «предложение AI» (`shadowed_by="user"`), не перекрывая ручную правку.
- Пользователь может подтвердить предложение на вкладке **Символы** (`promote_symbol`, `ai -> user`).
- Каждый запуск `FirmwareAgent.run()` выполняется в одной транзакции (`begin_transaction` / `commit_transaction` / `rollback_transaction`). Откат всего запуска — одно нажатие **Undo** (`Ctrl+Alt+Z`).
- В `MainWindow` воркер получает изолированный снимок `AnalysisDB.from_dict(db.to_dict())`; при отмене или ошибке основная БД не изменяется.

## 3. Инструменты `FirmwareAgent`

- **Read-only:** `list_functions`, `get_function_asm` (с чанкингом), `search_asm`, `get_xrefs`, `get_annotations`, `get_mcu_info`.
- **Write (строго `layer="ai"`, скрыты в `read_only=True`):** `rename_function`, `rename_variable`, `set_comment`, `set_function_summary`, `add_finding`, `define_type`.
- **Режимы LLM:** `native_tools` (`tools=` API через LiteLLM), `json_loop` (для локальных моделей без нативного tool calling), `auto` (`native_tools` + автоматический fallback в `json_loop`).
- **Политика приватности:** переиспользуется `AIOrchestrator._validate_endpoint_policy()` (`local_only`, loopback-проверка, запрет HTTP с API-ключом наружу, строгая изоляция ключей по провайдерам).

## 4. Многоархитектурные бэкенды (`core/backends/`)

| Бэкенд | ID | Архитектуры | Режим | Зависимость |
|---|---|---|---|---|
| `AVRBackend` | `avr` | AVR (`atmega328p`, `atmega2560`, `attiny85`) | Round-trip бит-в-бит | `avr-gcc`/`avr-as`/`avr-objdump`/`avr-objcopy` |
| `GenericObjdumpBackend` | `objdump` | ARM Cortex-M, RISC-V, PowerPC, TriCore | Read-only (анализ) | `<prefix>-objdump` |
| `CapstoneBackend` | `capstone` | ARM, RISC-V, PowerPC, TriCore, AVR | Read-only (in-process) | `pip install capstone` (опционально) |
| `RizinBackend` | `rizin` | TriCore, PowerPC, ARM, RISC-V, AVR | Read-only (с `aa`/`aflj`) | `rizin` или `r2` CLI |
| `GhidraHeadlessBackend` | `ghidra` | TriCore, PowerPC, ARM, RISC-V, AVR | Read-only (экспорт JSON) | `analyzeHeadless` (Ghidra) |

## 5. Как добавить новый МК / ЭБУ

1. Добавить профиль в `core/mcu_profiles.py` (указать `architecture`, `endianness`, `word_size`, `address_bits`, `default_base_addr`, `preferred_backends`, `memory_map`, `objdump_prefixes` / `capstone_spec` / `rizin_arch` / `ghidra_lang`).
2. При необходимости новой архитектуры реализовать подкласс `BaseBackend` и зарегистрировать его в `core/backends/registry.py`.
