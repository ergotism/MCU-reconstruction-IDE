# AGENTS.md — MCU Reconstruction IDE

Руководство для агента-разработчика, работающего с этим репозиторием.

## 1. Разделение двух агентов

В проекте существуют **два разных агента** — не смешивать их роли и код:
1. **Агент разработки (внешний):** редактирует код самой IDE, тесты, конфиги и документацию.
2. **Внутренний AI-агент анализа прошивок (`core/ai/`):** работает внутри приложения поверх дизассемблированного/декомпилированного кода прошивок МК (аннотации, комментарии, имена функций и переменных, поиск багов, реконструкция C/C++).

Внутренний агент не должен напрямую трогать виджеты `gui/` или перезаписывать защищённый оригинал прошивки и ручную разметку пользователя.

## 2. Текущая структура проекта

- `main.py` — точка входа GUI (PySide6).
- `core/hex_utils.py` — безопасная загрузка Intel HEX / BIN с проверкой размера файла и адресного разрыва (защита от OOM).
- `core/config_manager.py` — `ConfigManager` (хранит `settings.json` в пользовательском каталоге ОС, атомарная запись, `0o600` на POSIX).
- `core/project_manager.py` — создание/открытие проектов, валидация имени (без path traversal), read-only бэкап оригинала прошивки, сохранение C++ и AI-аннотаций.
- `core/backends/base_backend.py` — абстрактный контракт `BaseBackend` (`check_tools`, `disassemble`, `assemble`, `round_trip_verify`).
- `core/backends/avr_backend.py` — реализация `BaseBackend` для AVR (плюс legacy-алиасы `disassemble_to_gnu_asm`, `assemble_and_link`).
- `core/binary_verifier.py` — каноническое побитовое сравнение образов `compare_files()` (dict) и `verify_bit_exact()` (tuple).
- `core/ai/prompts.py` — шаблоны промптов (плейсхолдеры вида `__NAME__`, подстановка строго однопроходная).
- `core/ai/ai_orchestrator.py` — `AIOrchestrator` (Pydantic-валидация, строгая изоляция ключей по провайдерам, политика `local_only`, префиксы LiteLLM).
- `core/cpp_compiler.py` — сборка восстановленного C++ с проверкой директив `check_cpp_safety()`.
- `core/emulator/emulator_engine.py` — запуск `simavr`; при его отсутствии возвращает `is_mock=True, success=False` (запрещены фиктивные 100% PASS).
- `core/behavioral_verifier.py` — `BehavioralVerifier` (`compare_executions`, `run_full_verification`, `verify_io_equivalence`).
- `core/hardware_manager.py` — обёртка над `avrdude` (чтение lock-битов и Flash).
- `core/terminal/serial_client.py` — `SerialClient` (`open_port` / `close_port`, не перекрывать `QObject.connect` / `disconnect`).
- `gui/` — окно `MainWindow`, доки (`AIDockWidget`, `SerialDockWidget`), редактор, подсветка, темы, диалоги.

## 3. Обязательные правила безопасности и качества

- Никакого `shell=True` в `subprocess.run`; всегда задавать `timeout` и валидировать аргументы CLI.
- Любые файлы Intel HEX читать через `core/hex_utils.py` до материализации плоского буфера.
- Никогда не подмешивать API-ключ одного AI-провайдера в другой (в частности, не передавать `OPENAI_API_KEY` в `ollama` / `anthropic` / `deepseek`).
- Не отключать проверку `local_only` и запрет отправки API-ключа по открытому `http://` на внешний хост.
- Вывод LLM в `QTextEdit` вставлять только через `setPlainText()`, не через `setText()` / `setHtml()`.
- Сохранять SHA-256 в нижнем регистре.
- При запуске `QThread` в GUI запрещать параллельный перезапуск без завершения предыдущего потока и корректно останавливать потоки в `closeEvent`.
- Любое изменение контракта в `core/` сопровождать обновлением вызовов в `gui/` и тестов в `tests/`.

## 4. Запуск тестов

```bash
QT_QPA_PLATFORM=offscreen python -m unittest tests/test_p0_security_and_contracts.py -v
QT_QPA_PLATFORM=offscreen python -m unittest discover -s tests -p "test_stage*.py" -v
```
