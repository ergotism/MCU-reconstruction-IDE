from pathlib import Path

from PySide6.QtWidgets import QApplication, QMessageBox

from core.analysis.analysis_db import FunctionRecord
from core.toolchain_finder import ToolchainPaths
from gui.main_window import MainWindow


FIXTURE = Path(__file__).parent / "fixtures" / "stage6a_reset_slice.asm"


def test_gui_reachability_report_separates_reset_and_isr_roots(tmp_path, monkeypatch):
    app = QApplication.instance() or QApplication([])
    window = MainWindow(toolchain=ToolchainPaths(), workspace_dir=tmp_path / "workspace")
    window.analysis_db.functions["0x00B8"] = FunctionRecord(
        address=0x00B8, address_hex="0x00B8", original_name="reset_handler"
    )
    window.analysis_db.functions["0x0226"] = FunctionRecord(
        address=0x0226, address_hex="0x0226", original_name="ISR_TIMER0_OVF"
    )
    window._set_raw_asm(FIXTURE.read_text(encoding="utf-8"))

    shown = []
    monkeypatch.setattr(QMessageBox, "information", lambda *args: shown.append(args))
    window.action_analyze_reachability()
    app.processEvents()

    assert len(shown) == 1
    report_text = shown[0][2]
    assert "reset_handler @ 0x00B8" in report_text
    assert "ISR_TIMER0_OVF @ 0x0226" in report_text
    assert "не доказывает, что прерывание включено" in report_text
    window.close()
