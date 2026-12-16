# core/i18n.py
import sys
from pathlib import Path

_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent

from core.config_manager import config

TRANSLATIONS = {
    "ru": {
        "app_title": "MCU Reverse & Verification IDE — Декомпиляция и аудит прошивок",
        "menu_file": "Файл",
        "menu_tools": "Инструменты",
        "menu_settings": "Настройки",
        "menu_help": "Справка",
        "menu_exit": "Выход",

        "btn_new_project": "Новый проект",
        "btn_open_project": "Открыть проект",
        "btn_open_hex": "Открыть .HEX / .BIN",
        "btn_dump_mcu": "Считать с платы",
        "btn_disasm_verify": "Дизассемблировать (Бит-в-бит)",
        "btn_reasm_verify": "Пересобрать ASM",
        "btn_ai_reconstruct": "Запустить AI-реконструкцию",
        "btn_compile_cpp": "Скомпилировать C++",
        "btn_verify_io": "Верификация Вход/Выход",
        "btn_settings": "Настройки",

        "tab_asm": "Ассемблерный листинг с комментариями (GNU ASM)",
        "tab_cpp": "Реконструированный C/C++",
        "dock_terminal": "Аппаратный терминал & Тестер",
        "dock_ai": "Панель AI-аудита и Верификации",

        "v1_title": "Верификация №1: Ассемблер Бит-в-Бит",
        "v2_title": "Верификация №2: Поведение Вход/Выход",
        "bugs_title": "Найденные уязвимости и аппаратные баги",
        "notes_title": "Заметки AI и сводка аннотаций",

        "status_ready": "Готов к работе",
        "status_disasm_progress": "Дизассемблирование и побитовая проверка...",
        "status_reasm_progress": "Сохранение, пересборка ASM и побитовая проверка...",
        "status_ai_progress": "AI анализирует граф вызовов и ищет уязвимости...",
        "status_compile_progress": "Компиляция C/C++ в .HEX...",
        "status_io_progress": "Эмуляция и проверка реакций на тестовые стимулы...",
        "status_dump_progress": "Чтение прошивки с микроконтроллера через avrdude...",

        "msg_proj_created": "Проект успешно создан в папке:",
        "msg_backup_ok": "Оригинал прошивки заблокирован от перезаписи (Read-Only)!\nSHA-256:",
        "msg_v1_ok": "Верификация #1 пройдена: 100.00% побитовое совпадение с оригиналом!",
        "msg_v1_fail": "Верификация #1 не пройдена: обнаружены расхождения с оригиналом!",
        "msg_v2_ok": "Верификация #2 пройдена: 100% поведенческая эквивалентность!",
        "msg_v2_unavailable": "Верификация #2 недоступна: simavr не установлен.",

        "serial_terminal_title": "Аппаратный терминал (UART)",
        "btn_connect": "Подключить",
        "btn_disconnect": "Отключить",
        "chk_hex_view": "HEX вывод",
        "chk_autoscroll": "Автопрокрутка",
        "btn_clear": "Очистить",
        "btn_send": "Отправить",

        "dump_dialog_title": "Считать прошивку с МК (avrdude)",
        "dump_check_security": "Проверить Lock- и Fuse-биты перед чтением Flash",
        "dump_start": "Считать Flash",
        "btn_cancel": "Отмена",

        "ai_tab_audit": "Аудит",
        "ai_tab_agent": "AI-Агент",
        "ai_tab_symbols": "Символы",
        "agent_run": "Запустить",
        "agent_stop": "Стоп",
        "agent_read_only": "Только чтение (без правок)",
        "agent_undo": "↶ Отменить",
        "agent_redo": "↷ Повторить",
        "agent_placeholder": "Задача для внутреннего AI-агента (напр.: проаннотируй sub_0010 и найди баги)...",
        "symbols_promote": "Подтвердить в user",
        "btn_overlay_annotations": "Аннотации",
        "status_agent_progress": "Внутренний AI-агент анализирует прошивку...",
        "menu_edit": "Правка",
        "btn_undo_analysis": "Отменить правку анализа",
        "btn_redo_analysis": "Повторить правку анализа",
        "agent_clear_chat": "Очистить чат",
        "agent_review_chk": "Ревью перед применением",
        "tab_strings": "Строки (Strings)",
        "tab_hex_entropy": "Hex & Энтропия",
        "ai_tab_git": "Git",
        "btn_save_asm": "Сохранить ASM",
        "btn_save_cpp": "Сохранить C++",
        "btn_flash_mcu": "Прошить МК",
        "flash_dialog_title": "Прошить микроконтроллер AVR (avrdude)",
        "flash_start": "Записать во Flash",
        "status_flash_progress": "Запись прошивки во Flash через avrdude...",
        "dump_eeprom_chk": "Также считать EEPROM (если поддерживается)",
        "dump_touch_1200_chk": "Сброс 1200 bps перед связью (Leonardo / Micro / Nano Every)",
    },
    "en": {
        "app_title": "MCU Reverse & Verification IDE — Firmware Reconstruction & Audit",
        "menu_file": "File",
        "menu_tools": "Tools",
        "menu_settings": "Settings",
        "menu_help": "Help",
        "menu_exit": "Exit",

        "btn_new_project": "New Project",
        "btn_open_project": "Open Project",
        "btn_open_hex": "Open .HEX / .BIN",
        "btn_dump_mcu": "Dump from Board",
        "btn_disasm_verify": "Disasm & Verify Bit-Exact",
        "btn_reasm_verify": "Reassemble ASM",
        "btn_ai_reconstruct": "Run AI Reconstruction",
        "btn_compile_cpp": "Compile C++",
        "btn_verify_io": "Run I/O Verification",
        "btn_settings": "Settings",

        "tab_asm": "Disassembled & Verified ASM (GNU Syntax)",
        "tab_cpp": "Reconstructed C/C++",
        "dock_terminal": "Hardware Terminal & Tester",
        "dock_ai": "AI Audit & Verification Panel",

        "v1_title": "Verification #1: Bit-Exact ASM",
        "v2_title": "Verification #2: I/O Behavioral",
        "bugs_title": "Detected Vulnerabilities & Hardware Bugs",
        "notes_title": "AI Notes & Annotation Summary",

        "status_ready": "Ready",
        "status_disasm_progress": "Disassembling and bit-exact verifying...",
        "status_reasm_progress": "Saving, reassembling ASM and verifying bit-exact...",
        "status_ai_progress": "AI analyzing call graph and checking security...",
        "status_compile_progress": "Compiling C/C++ into .HEX...",
        "status_io_progress": "Simulating and verifying I/O behavior...",
        "status_dump_progress": "Dumping flash memory from MCU via avrdude...",

        "msg_proj_created": "Project successfully created in:",
        "msg_backup_ok": "Original firmware locked (Read-Only)!\nSHA-256:",
        "msg_v1_ok": "Verification #1 PASSED: 100.00% bit-exact match with original!",
        "msg_v1_fail": "Verification #1 FAILED: bit-level mismatches detected!",
        "msg_v2_ok": "Verification #2 PASSED: 100% behavioral equivalence!",
        "msg_v2_unavailable": "Verification #2 unavailable: simavr is not installed.",

        "serial_terminal_title": "Serial Terminal (UART)",
        "btn_connect": "Connect",
        "btn_disconnect": "Disconnect",
        "chk_hex_view": "HEX view",
        "chk_autoscroll": "Autoscroll",
        "btn_clear": "Clear",
        "btn_send": "Send",

        "dump_dialog_title": "Dump Firmware from MCU (avrdude)",
        "dump_check_security": "Check Lock and Fuse bits before dumping Flash",
        "dump_start": "Read Flash",
        "btn_cancel": "Cancel",

        "ai_tab_audit": "Audit",
        "ai_tab_agent": "AI Agent",
        "ai_tab_symbols": "Symbols",
        "agent_run": "Run",
        "agent_stop": "Stop",
        "agent_read_only": "Read-only (no edits)",
        "agent_undo": "↶ Undo",
        "agent_redo": "↷ Redo",
        "agent_placeholder": "Task for internal AI agent (e.g.: annotate sub_0010 and find bugs)...",
        "symbols_promote": "Promote to user",
        "btn_overlay_annotations": "Annotations",
        "status_agent_progress": "Internal AI agent is analyzing firmware...",
        "menu_edit": "Edit",
        "btn_undo_analysis": "Undo analysis change",
        "btn_redo_analysis": "Redo analysis change",
        "agent_clear_chat": "Clear chat",
        "agent_review_chk": "Review before apply",
        "tab_strings": "Strings",
        "tab_hex_entropy": "Hex & Entropy",
        "ai_tab_git": "Git",
        "btn_save_asm": "Save ASM",
        "btn_save_cpp": "Save C++",
        "btn_flash_mcu": "Flash Board",
        "flash_dialog_title": "Flash AVR Microcontroller (avrdude)",
        "flash_start": "Write Flash",
        "status_flash_progress": "Flashing firmware to MCU via avrdude...",
        "dump_eeprom_chk": "Also read EEPROM (if available)",
        "dump_touch_1200_chk": "1200-bps reset touch first (Leonardo / Micro / Nano Every)",
    },
}


def tr(key: str) -> str:
    lang = config.get("language", "ru")
    return TRANSLATIONS.get(lang, TRANSLATIONS["en"]).get(key, key)
