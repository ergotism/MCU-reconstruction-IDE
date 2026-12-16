# core/i18n.py
import sys
from pathlib import Path

# Автопоиск корня проекта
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
        
        "btn_new_project": "Новый проект",
        "btn_open_project": "Открыть проект",
        "btn_open_hex": "Открыть .HEX / .BIN",
        "btn_dump_mcu": "Считать с платы",
        "btn_disasm_verify": "Дизассемблировать (Бит-в-бит)",
        "btn_ai_reconstruct": "Запустить AI-реконструкцию",
        "btn_compile_cpp": "Скомпилировать C++",
        "btn_verify_io": "Верификация Вход/Выход",
        "btn_settings": "Настройки",
        
        "tab_asm": "Ассемблерный листинг с комментариями (GNU ASM)",
        "tab_cpp": "Реконструированный C/C++ (Arduino compatible)",
        "dock_terminal": "Аппаратный терминал & Тестер",
        "dock_ai": "Панель AI-аудита и Верификации",
        
        "v1_title": "Верификация №1: Ассемблер Бит-в-Бит",
        "v2_title": "Верификация №2: Поведение Вход/Выход",
        "bugs_title": "Найденные уязвимости и аппаратные баги",
        "notes_title": "Заметки AI по реконструкции",
        
        "status_ready": "Готов к работе",
        "status_disasm_progress": "Дизассемблирование и побитовая проверка...",
        "status_ai_progress": "AI анализирует граф вызовов и ищет уязвимости...",
        "status_io_progress": "Эмуляция и проверка реакций на тестовые стимулы...",
        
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
    },
    "en": {
        "app_title": "MCU Reverse & Verification IDE — Firmware Reconstruction & Audit",
        "menu_file": "File",
        "menu_tools": "Tools",
        "menu_settings": "Settings",
        "menu_help": "Help",
        
        "btn_new_project": "New Project",
        "btn_open_project": "Open Project",
        "btn_open_hex": "Open .HEX / .BIN",
        "btn_dump_mcu": "Dump from Board",
        "btn_disasm_verify": "Disasm & Verify Bit-Exact",
        "btn_ai_reconstruct": "Run AI Reconstruction",
        "btn_compile_cpp": "Compile Reconstructed C++",
        "btn_verify_io": "Run I/O Verification",
        "btn_settings": "Settings",
        
        "tab_asm": "Disassembled & Verified ASM (GNU Syntax)",
        "tab_cpp": "Reconstructed C/C++ (Arduino Compatible)",
        "dock_terminal": "Hardware Terminal & Tester",
        "dock_ai": "AI Audit & Verification Panel",
        
        "v1_title": "Verification #1: Bit-Exact ASM",
        "v2_title": "Verification #2: I/O Behavioral",
        "bugs_title": "Detected Vulnerabilities & Hardware Bugs",
        "notes_title": "AI Reconstruction Notes",
        
        "status_ready": "Ready",
        "status_disasm_progress": "Disassembling and bit-exact verifying...",
        "status_ai_progress": "AI analyzing call graph and checking security...",
        "status_io_progress": "Simulating and verifying I/O behavior...",
        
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
    }
}


def tr(key: str) -> str:
    lang = config.get("language", "ru")
    return TRANSLATIONS.get(lang, TRANSLATIONS["en"]).get(key, key)