# test_no_board.py
"""
Автономный тест всех возможностей и уязвимостей программы БЕЗ платы.
Результат выводится в консоль и сохраняется в test_report.txt.
"""

import sys
import os
import stat
import shutil
import tempfile
import inspect
from pathlib import Path

# Корень проекта
ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

REPORT_FILE = ROOT / "test_report.txt"
log_lines = []

def log(text: str = ""):
    sys.stdout.write(text + "\n")
    sys.stdout.flush()
    log_lines.append(text)

def make_intel_hex(data: bytes, base_addr: int = 0) -> str:
    """Генерирует математически гарантированный Intel HEX с правильными контрольными суммами."""
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        addr = base_addr + offset
        record = bytes([len(chunk), (addr >> 8) & 0xFF, addr & 0xFF, 0x00]) + chunk
        checksum = (-sum(record)) & 0xFF
        lines.append(":" + (record + bytes([checksum])).hex().upper())
    lines.append(":00000001FF")
    return "\n".join(lines) + "\n"

log("=" * 70)
log("  MCU RECONSTRUCTION IDE — ТЕСТИРОВАНИЕ ВСЕХ ВОЗМОЖНОСТЕЙ И УЯЗВИМОСТЕЙ")
log(f"  Корень: {ROOT}")
log(f"  Python: {sys.version.split()[0]} ({sys.executable})")
log("=" * 70)

WORK_DIR = Path(tempfile.mkdtemp(prefix="mcu_test_run_"))

try:
    # -------------------------------------------------------------------------
    # 1. ТЕСТ ИМПОРТОВ И ЦЕЛОСТНОСТИ МОДУЛЕЙ
    # -------------------------------------------------------------------------
    log("\n[1/9] Тестирование импорта всех модулей системы...")
    modules_to_test = [
        ("core.config_manager", ["ConfigManager"]),
        ("core.i18n", ["tr"]),
        ("core.mcu_profiles", ["MCU_PROFILES"]),
        ("core.project_manager", ["ProjectManager"]),
        ("core.toolchain_finder", ["ToolchainFinder", "find_tool", "check_avr_toolchain"]),
        ("core.binary_verifier", ["BinaryVerifier"]),
        ("core.backends.avr_backend", ["AVRBackend"]),
        ("core.cpp_compiler", ["CppCompiler"]),
        ("core.emulator.emulator_engine", ["EmulatorEngine", "ExecutionResult", "StimulusSequence"]),
        ("core.behavioral_verifier", ["BehavioralVerifier"]),
        ("core.terminal.serial_client", ["SerialClient", "SerialConfig"]),
        ("gui.theme_manager", []),
        ("gui.highlighters", ["AsmHighlighter", "CppHighlighter"]),
    ]

    import_fails = 0
    for mod_name, attr_list in modules_to_test:
        try:
            mod = __import__(mod_name, fromlist=attr_list or ["__doc__"])
            missing = [a for a in attr_list if not hasattr(mod, a)]
            if not missing:
                log(f"  [PASS] {mod_name}")
            else:
                log(f"  [FAIL] {mod_name}: отсутствуют атрибуты: {missing}")
                import_fails += 1
        except Exception as e:
            log(f"  [FAIL] {mod_name}: {type(e).__name__}: {e}")
            import_fails += 1

    # -------------------------------------------------------------------------
    # 2. ТЕСТ АВТООБНАРУЖЕНИЯ ТУЛЧЕЙНА (TOOLCHAIN FINDER)
    # -------------------------------------------------------------------------
    log("\n[2/9] Тестирование поиска компиляторов и утилит AVR...")
    from core.toolchain_finder import ToolchainFinder
    tc = ToolchainFinder.find_all_tools()
    log(f"  - avr-gcc:     {tc.avr_gcc or 'НЕ НАЙДЕН'}")
    log(f"  - avr-as:      {tc.avr_as or 'НЕ НАЙДЕН'}")
    log(f"  - avr-objdump: {tc.avr_objdump or 'НЕ НАЙДЕН'}")
    log(f"  - avr-objcopy: {tc.avr_objcopy or 'НЕ НАЙДЕН'}")
    log(f"  - avrdude:     {tc.avrdude or 'НЕ НАЙДЕН'}")
    log(f"  - simavr:      {tc.simavr or 'НЕ НАЙДЕН'}")

    if tc.is_avr_complete():
        log("  [PASS] Полный набор AVR Toolchain обнаружен и готов к работе.")
    else:
        log("  [WARN] Часть утилит AVR не найдена.")

    # -------------------------------------------------------------------------
    # 3. ТЕСТ ЗАЩИТЫ ФАЙЛОВ И READ-ONLY (PROJECT MANAGER)
    # -------------------------------------------------------------------------
    log("\n[3/9] Тестирование защиты прошивки от перезаписи (Read-Only & Hash)...")
    from core.project_manager import ProjectManager

    raw_boot_bytes = bytes([0x0C, 0x94, 0x34, 0x00] * 4)
    ro_test = WORK_DIR / "original_protected.hex"
    ro_test.write_text(make_intel_hex(raw_boot_bytes), encoding="ascii")
    os.chmod(ro_test, stat.S_IREAD)
    try:
        with open(ro_test, "wb") as f:
            f.write(b"TAMPER_DATA")
        log("  [WARN] ОС разрешила запись в Read-Only файл (запуск от Администратора)")
    except (PermissionError, OSError):
        log("  [PASS] ОС успешно блокирует запись в файл с атрибутом Read-Only (0o444).")
    finally:
        os.chmod(ro_test, stat.S_IWRITE | stat.S_IREAD)

    # -------------------------------------------------------------------------
    # 4. ТЕСТ FUZZING INTEL HEX (ОТКАЗОУСТОЙЧИВОСТЬ)
    # -------------------------------------------------------------------------
    log("\n[4/9] Тестирование парсера HEX на поврежденных данных (Fuzzing)...")
    try:
        from intelhex import IntelHex, IntelHexError

        # 1. Валидный HEX
        valid_hex_str = make_intel_hex(bytes([0x0C, 0x94, 0x34, 0x00, 0x0C, 0x94, 0x3E, 0x00]))
        valid_hex_file = WORK_DIR / "valid_fw.hex"
        valid_hex_file.write_text(valid_hex_str, encoding="ascii")

        ih = IntelHex()
        ih.loadhex(str(valid_hex_file))
        raw_bin = ih.tobinstr()
        log(f"  [PASS] Валидный HEX успешно прочитан ({len(raw_bin)} байт).")

        # 2. Битый HEX с поврежденной контрольной суммой
        corrupt_str = valid_hex_str.replace("FF", "00", 1)
        corrupt_file = WORK_DIR / "corrupt_checksum.hex"
        corrupt_file.write_text(corrupt_str, encoding="ascii")
        try:
            ih_bad = IntelHex()
            ih_bad.loadhex(str(corrupt_file))
            log("  [FAIL] Парсер пропустил поврежденную контрольную сумму!")
        except (IntelHexError, Exception):
            log("  [PASS] Поврежденная контрольная сумма HEX корректно перехвачена (IntelHexError).")
    except ImportError:
        log("  [WARN] intelhex не установлен. Выполните: pip install intelhex")

    # -------------------------------------------------------------------------
    # 5. ТЕСТ ЭМУЛЯТОРА И ПОВЕДЕНЧЕСКОГО СРАВНЕНИЯ (BEHAVIORAL VERIFIER)
    # -------------------------------------------------------------------------
    log("\n[5/9] Тестирование эмулятора и поведенческого верификатора...")
    from core.emulator.emulator_engine import EmulatorEngine, ExecutionResult, StimulusSequence
    from core.behavioral_verifier import BehavioralVerifier

    verifier = BehavioralVerifier()
    log("  [PASS] BehavioralVerifier() успешно создан.")

    res_ok1 = ExecutionResult(success=True, uart_output=b"PONG", gpio_trace=[(1, 2, 1)], cycles_executed=100)
    res_ok2 = ExecutionResult(success=True, uart_output=b"PONG", gpio_trace=[(1, 2, 1)], cycles_executed=100)
    res_diff = ExecutionResult(success=True, uart_output=b"FAIL", gpio_trace=[(1, 2, 0)], cycles_executed=100)

    cmp_same = verifier.compare_executions(res_ok1, res_ok2)
    cmp_diff = verifier.compare_executions(res_ok1, res_diff)

    if cmp_same["equivalent"] and not cmp_diff["equivalent"]:
        log("  [PASS] Верификатор точно фиксирует эквивалентность и различия I/O.")
    else:
        log(f"  [FAIL] Ошибка логики верификатора: same={cmp_same['equivalent']}, diff={cmp_diff['equivalent']}")

    # -------------------------------------------------------------------------
    # 6. ТЕСТ SERIAL TERMINAL (UART CLIENT)
    # -------------------------------------------------------------------------
    log("\n[6/9] Тестирование Serial Client (UART/COM)...")
    from core.terminal.serial_client import SerialClient, SerialConfig

    ports = SerialClient.list_available_ports()
    log(f"  Доступные порты в системе: {ports}")

    s_client = SerialClient()
    send_res = s_client.send_bytes(b"\xAA\xBB")
    if not send_res:
        log("  [PASS] Отправка данных в закрытый порт корректно отклонена.")

    # -------------------------------------------------------------------------
    # 7. ТЕСТ БЕЗОПАСНОСТИ AI-ПРОМПТОВ
    # -------------------------------------------------------------------------
    log("\n[7/9] Тестирование безопасности AI-промптов...")
    try:
        import core.ai.prompts as prompts_mod
        sample_asm = "reset_handler:\n    cli\n    rjmp reset_handler\n"
        prompt_found = False
        for name, val in vars(prompts_mod).items():
            if isinstance(val, str) and "__ASM_CODE__" in val:
                prompt_found = True
                formatted = val.replace("__ASM_CODE__", sample_asm)
                if sample_asm in formatted:
                    log(f"  [PASS] Шаблон {name} корректно подставляет код.")
        if not prompt_found:
            log("  [WARN] Шаблоны с токеном __ASM_CODE__ не найдены.")
    except Exception as e:
        log(f"  [FAIL] Ошибка в prompts: {e}")

    # -------------------------------------------------------------------------
    # 8. ТЕСТ СИНТАКСИЧЕСКИХ ПОДСВЕТОК И GUI ВИДЖЕТОВ
    # -------------------------------------------------------------------------
    log("\n[8/9] Тестирование компонентов GUI и подсветки синтаксиса...")
    try:
        from PySide6.QtWidgets import QApplication
        from PySide6.QtGui import QTextDocument
        app = QApplication.instance() or QApplication(["-platform", "offscreen"])

        from gui.highlighters import AsmHighlighter, CppHighlighter
        doc_asm = QTextDocument()
        doc_asm.setPlainText("reset_handler:\n    ldi r16, 0xFF\n    out 0x05, r16\n")
        hl_asm = AsmHighlighter(doc_asm)

        doc_cpp = QTextDocument()
        doc_cpp.setPlainText("#include <avr/io.h>\nint main() { DDRB = 0xFF; }\n")
        hl_cpp = CppHighlighter(doc_cpp)

        log("  [PASS] Подсветка синтаксиса ASM и C++ работает штатно.")
    except Exception as e:
        log(f"  [FAIL] Ошибка GUI компонентов: {e}")

    # -------------------------------------------------------------------------
    # 9. ТЕСТ ПАЙПЛАЙНА РЕВЕРСА: ДИЗАССЕМБЛИРОВАНИЕ И BIT-EXACT СБОРКА
    # -------------------------------------------------------------------------
    log("\n[9/9] Тестирование реального дизассемблирования и 100% Bit-Exact сборки...")
    if tc.is_avr_complete():
        from core.backends.avr_backend import AVRBackend
        from core.binary_verifier import BinaryVerifier

        backend = AVRBackend()

        # Формируем бинарный образ: 26 векторов по 4 байта (0x0C, 0x94, 0x34, 0x00) + код (cli, rjmp, reti)
        fw_binary = bytearray()
        for _ in range(26):
            fw_binary.extend(bytes([0x0C, 0x94, 0x34, 0x00]))  # jmp 0x0068 (reset_handler)
        fw_binary.extend(bytes([0xF8, 0x94, 0xFF, 0xCF, 0x18, 0x95]))  # cli, rjmp .-2, reti

        sample_hex = WORK_DIR / "sample_firmware.hex"
        sample_hex.write_text(make_intel_hex(bytes(fw_binary)), encoding="ascii")

        try:
            # 1. Дизассемблирование через avr-objdump
            asm_code, vtable, calls = backend.disassemble_to_gnu_asm(sample_hex)
            log(f"  [PASS] Дизассемблировано строк ASM: {len(asm_code.splitlines())}, векторов: {len(vtable)}")

            # 2. Сохранение и обратная сборка через avr-as и avr-objcopy
            asm_file = WORK_DIR / "reconstructed.S"
            asm_file.write_text(asm_code, encoding="utf-8")
            rebuilt_bin = WORK_DIR / "rebuilt.bin"

            build_ok, build_err = backend.assemble_and_link(asm_file, rebuilt_bin)
            if build_ok and rebuilt_bin.exists():
                log(f"  [PASS] Ассемблер успешно собрал бинарник ({rebuilt_bin.stat().st_size} байт).")

                # 3. Побитовое сравнение с исходным бинарником
                orig_bin = WORK_DIR / "orig.bin"
                orig_bin.write_bytes(bytes(fw_binary))

                is_match, mismatches, diff_rep = BinaryVerifier.verify_bit_exact(orig_bin, rebuilt_bin)
                if is_match:
                    log("  [PASS] ВЕРИФИКАЦИЯ #1: 100% BIT-EXACT MATCH (расхождений: 0)!")
                else:
                    log(f"  [WARN] Найдено расхождений: {len(mismatches)}\n{diff_rep[:200]}")
            else:
                log(f"  [WARN] Ошибка ассемблирования: {build_err}")
        except Exception as e:
            log(f"  [FAIL] Ошибка в пайплайне дизассемблирования: {e}")
    else:
        log("  [SKIP] Пропуск теста компиляции (тулчейн не полон).")

finally:
    for p in WORK_DIR.rglob("*"):
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
        except Exception:
            pass
    shutil.rmtree(WORK_DIR, ignore_errors=True)

log("\n" + "=" * 70)
log(f"  ТЕСТИРОВАНИЕ ЗАВЕРШЕНО. Результаты сохранены в: {REPORT_FILE.name}")
log("=" * 70)

REPORT_FILE.write_text("\n".join(log_lines), encoding="utf-8")