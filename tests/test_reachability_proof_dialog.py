from pathlib import Path

from PySide6.QtWidgets import QApplication, QMessageBox

from core.analysis.analysis_db import FunctionRecord
from core.toolchain_finder import ToolchainPaths
from gui.main_window import MainWindow


FIXTURE = Path(__file__).parent / "fixtures" / "stage6a_reset_slice.asm"


def test_dialog_explains_pruned_branch_and_nonreturning_call(tmp_path, monkeypatch):
    app = QApplication.instance() or QApplication([])
    window = MainWindow(toolchain=ToolchainPaths(), workspace_dir=tmp_path / "workspace")
    window.analysis_db.functions["0x00B8"] = FunctionRecord(
        address=0x00B8, address_hex="0x00B8", original_name="reset_handler"
    )
    window._set_raw_asm(FIXTURE.read_text(encoding="utf-8"))

    shown = []
    monkeypatch.setattr(QMessageBox, "information", lambda *args: shown.append(args))
    window.action_analyze_reachability()
    app.processEvents()

    assert len(shown) == 1
    text = shown[0][2]
    assert "0x0390: BREQ taken" in text
    assert "SBIW r28, 0x00 at 0x038E" in text
    assert "0x00D4 -> 0x02BA" in text
    assert "Инвентаризация мнемоник" in text
    assert "TCCR0A:write" in text
    assert "Непрямые обращения через указатели" in text
    window.close()
