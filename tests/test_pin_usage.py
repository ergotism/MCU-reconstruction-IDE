"""Список пинов по машинному коду: анализатор, комментарий в C++ и GUI."""
import os
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from core.analysis.pin_usage import PIN_BLOCK_BEGIN, PIN_BLOCK_END, build_pin_block, insert_pin_block
from core.toolchain_finder import ToolchainPaths

FIXTURES = Path(__file__).parent / "fixtures"


def _asm(name: str) -> str:
    return (FIXTURES / f"{name}.asm").read_text(encoding="utf-8")


def _build(name: str, mcu: str = "atmega328p", **kwargs):
    return build_pin_block(_asm(name), mcu_type=mcu, f_cpu=16_000_000, board_id="nano_new", **kwargs)


def _summaries(report) -> dict:
    return {item.name.split(" / ")[0]: (item.group, ", ".join(item.summary)) for item in report.pins}


def test_pins_chosen_through_flash_tables_variables_and_interrupts():
    _block, report = _build("pin_table")
    assert _summaries(report) == {
        "D1": ("output", "UART TX"),
        "D2": ("input", "INPUT_PULLUP, читается"),
        "D7": ("output", "OUTPUT, переключается"),           # адрес порта и маска из переменных
        "D8": ("output", "OUTPUT, переключается"),           # DDRB и PINB напрямую
        "D9": ("output", "OUTPUT, пишется HIGH и LOW, читается"),  # номер пина из переменной в ISR
        "D13": ("output", "OUTPUT, пишется HIGH и LOW"),
        "A3": ("input", "analogRead"),
    }
    # pin_write(ADCL & 7) выбирает пин во время работы: это не догадка, а пометка.
    assert len(report.unresolved) == 1 and "0x0298" in report.unresolved[0]
    site = report.pin("D13").sites["HIGH"][0]
    assert (site.address, site.callee) == (0x027A, "sub_013a")


def test_direct_port_writes_with_values_from_a_table():
    block, report = _build("ir_timer_table")
    assert _summaries(report) == {
        f"D{n}": ("output", "OUTPUT, пишется значение, вычисляемое в программе") for n in range(8, 12)
    }
    assert not report.unresolved
    assert "// Не определено статически: ничего." in block


def test_port_chosen_through_a_pointer_is_flagged_but_array_updates_are_not():
    _block, report = _build("pin_pointers")
    assert set(_summaries(report)) == {"D13"}  # *outputs[i] и *leds[i].port статически не найти
    (note,) = report.unresolved
    assert "возможно, это порт" in note and "0x00CC" in note and "0x00F0" in note
    assert "0x00FE" not in note  # flags[i] |= 1 — обычный массив


def _build_mega(name: str):
    return build_pin_block(_asm(name), mcu_type="atmega2560", f_cpu=16_000_000, board_id="mega_2560")


def test_mega_ports_peripherals_and_switch_through_eijmp():
    _block, report = _build_mega("pin_mega")
    written = "пишется HIGH, OUTPUT не задан (HIGH включает подтяжку)"
    assert _summaries(report) == {
        "D2": ("input", "прерывание INT4"),
        "D4": ("output", written),                  # ветви switch: переход по таблице через eijmp
        "D5": ("output", written),
        "D6": ("output", "OUTPUT, переключается"),  # в ISR_INT4
        "D14": ("output", "пишется HIGH, UART TX"),  # Serial3
        "D15": ("input", "UART RX"),
        "D38": ("output", "OUTPUT, пишется HIGH и LOW"),
        "D46": ("output", "OUTPUT, ШИМ (выход таймера)"),  # таймер 5
        "D48": ("output", written),
        "D49": ("output", written),
        "A9": ("input", "прерывание PCINT"),
        "A10": ("input", "analogRead"),             # MUX5 записан после ADMUX: это не A2
    }
    assert not report.unresolved


def test_mega_pin_number_and_function_pointer_kept_in_sram():
    _block, report = _build_mega("pin_mega_ram")
    assert _summaries(report) == {
        # beep_pin = 9 или 255: по 255 «порт» читается за концом таблиц и не считается
        "D9": ("output", "пишется LOW, OUTPUT не задан"),
        # hook() через eicall; байты указателя из разных записей не смешиваются (иначе и D53)
        "D52": ("output", "пишется HIGH, OUTPUT не задан (HIGH включает подтяжку)"),
        "A1": ("input", "analogRead"),
        "A3": ("input", "analogRead"),              # канал меняют в прерывании при автозапуске
    }
    assert not report.unresolved


def test_block_stays_a_single_comment_with_a_hostile_board_id():
    # board_id берётся из project.json, его могли изменить вручную.
    block, _report = build_pin_block(_asm("pin_table"), mcu_type="atmega328p", f_cpu=16_000_000,
                                     board_id="nano\n#error x \\")
    assert block.startswith(PIN_BLOCK_BEGIN) and block.endswith(PIN_BLOCK_END + "\n")
    assert all(line.startswith("//") and not line.endswith("\\") for line in block.splitlines())


def _code_after_block(text: str) -> str:
    return text.split(PIN_BLOCK_END + "\n\n", 1)[1]


def test_block_is_inserted_and_replaced_without_touching_code():
    code = "#include <avr/io.h>\nint main() {}\n"
    first = insert_pin_block(code, f"{PIN_BLOCK_BEGIN}\n// старый\n{PIN_BLOCK_END}\n")
    second = insert_pin_block(first, f"{PIN_BLOCK_BEGIN}\n// новый\n{PIN_BLOCK_END}\n")
    assert second.count(PIN_BLOCK_BEGIN) == 1 and "старый" not in second
    assert _code_after_block(second) == code


def test_unsupported_mcu_says_so_instead_of_listing_nothing():
    block, report = _build("pin_table", mcu="atmega4809")
    assert not report.supported
    assert "не поддерживается" in block and "Выходы" not in block


# --- GUI ----------------------------------------------------------------------

@pytest.fixture
def window(tmp_path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from gui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    win = MainWindow(toolchain=ToolchainPaths(), workspace_dir=tmp_path / "ws")
    win.current_mcu = "atmega328p"
    yield win
    _wait(win)
    win.close()
    app.processEvents()


def _wait(win) -> None:
    from PySide6.QtWidgets import QApplication

    deadline = time.monotonic() + 60
    while win.worker is not None or win._pending_pin_list is not None:
        QApplication.processEvents()
        time.sleep(0.01)
        assert time.monotonic() < deadline, "анализ пинов не завершился"
    QApplication.processEvents()


def test_cpp_from_ir_gets_the_pin_list_without_asking_twice(window):
    from PySide6.QtWidgets import QMessageBox

    window._set_raw_asm(_asm("pin_table"))
    window.action_generate_cpp_from_ir()
    assert not window.act_m_list_pins.isEnabled()  # анализ идёт в фоне
    _wait(window)
    text = window.cpp_editor.toPlainText()
    assert text.startswith(PIN_BLOCK_BEGIN) and "D13 / LED_BUILTIN (PB5)" in text
    assert "ISR(__vector_7)" in _code_after_block(text)

    # Тот же код со списком пинов — не «чужие правки»: ни вопроса, ни копии.
    with patch.object(QMessageBox, "question") as ask:
        window.action_generate_cpp_from_ir()
        _wait(window)
    ask.assert_not_called()
    assert window.cpp_editor.toPlainText() == text


def test_status_does_not_count_pins_for_an_unsupported_mcu(window):
    window.current_mcu = "atmega4809"
    window._set_raw_asm(_asm("pin_table"))
    window.action_list_pins()
    _wait(window)
    assert "не поддерживается" in window.cpp_editor.toPlainText()
    status = window.statusBar().currentMessage()
    assert "не поддерживается" in status and "выходов" not in status


def test_edits_inside_the_pin_list_are_not_lost_silently(window):
    from PySide6.QtWidgets import QMessageBox

    window.current_project_dir = window.pm.create_project("P", "atmega328p")
    window._set_raw_asm(_asm("pin_table"))
    window.action_generate_cpp_from_ir()
    _wait(window)
    window.cpp_editor.setPlainText(
        window.cpp_editor.toPlainText().replace("OUTPUT, пишется", "светодиод на кухне, пишется", 1))
    with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes) as ask:
        window.action_generate_cpp_from_ir()
        _wait(window)
    ask.assert_called_once()
    (backup,) = (window.current_project_dir / "reconstructed_src").glob("reconstructed_before_ir_*.cpp")
    assert "светодиод на кухне" in backup.read_text(encoding="utf-8")


def test_list_pins_keeps_the_code_and_supports_undo(window):
    window._set_raw_asm(_asm("pin_table"))
    code = "// мой код\nint main() {}\n"
    window.cpp_editor.setPlainText(code)
    for _ in range(2):
        window.action_list_pins()
        _wait(window)
    text = window.cpp_editor.toPlainText()
    assert text.count(PIN_BLOCK_BEGIN) == 1 and _code_after_block(text) == code
    window.cpp_editor.undo()
    window.cpp_editor.undo()
    assert window.cpp_editor.toPlainText() == code


def test_ai_code_is_saved_with_the_pin_list(window):
    window.current_project_dir = window.pm.create_project("P", "atmega328p")
    window._set_raw_asm(_asm("pin_table"))
    window._on_worker_finished({
        "type": "ai_reconstruct",
        "result": {"success": True, "annotated_functions": [],
                   "reconstructed_cpp": {"c_code": "int main() {}\n"}},
    })
    _wait(window)
    saved = (window.current_project_dir / "reconstructed_src" / "reconstructed.cpp").read_text(encoding="utf-8")
    assert saved == window.cpp_editor.toPlainText()
    assert saved.startswith(PIN_BLOCK_BEGIN) and saved.endswith("\n\nint main() {}\n")


def test_closing_the_window_stops_the_pin_analysis(window):
    from PySide6.QtWidgets import QApplication

    window._set_raw_asm(_asm("pin_table"))
    window.action_list_pins()
    worker = window.worker
    window._request_pin_list()  # второй запрос ждёт окончания первого
    window.close()
    assert not worker.isRunning()
    QApplication.processEvents()
    assert window.worker is None and window._pending_pin_list is None
