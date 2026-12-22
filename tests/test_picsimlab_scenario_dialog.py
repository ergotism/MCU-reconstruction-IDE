from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from PySide6.QtWidgets import QApplication

from gui.widgets.picsimlab_io_scenario_dialog import PICSimLabScenarioDialog


_APP = QApplication.instance() or QApplication([])


def choose(combo, value: str) -> None:
    index = combo.findData(value)
    assert index >= 0
    combo.setCurrentIndex(index)


def test_form_scenario_serializes_explicit_inputs_wait_and_outputs():
    dialog = PICSimLabScenarioDialog(["part[02].in[01]"], ["pin[19]"])
    step = dialog.step_editors[0]
    step.name_edit.setText("button-test")
    step.sync_spin.setValue(4)
    choose(step.input_table.cellWidget(0, 0), "part[02].in[01]")
    step.input_table.cellWidget(0, 1).setText("0")
    choose(step.output_table.cellWidget(0, 0), "pin[19]")
    assert dialog.get_steps() == [{
        "name": "button-test",
        "set": [{"object": "part[02].in[01]", "value": "0"}],
        "sync_events": 4,
        "observe": ["pin[19]"],
    }]
    dialog.close()


def test_form_loads_saved_steps_into_selection_controls():
    initial = [{
        "name": "saved-step",
        "set": [{"object": "part[02].in[01]", "value": 1}],
        "sync_events": 2,
        "observe": ["pin[19]"],
    }]
    dialog = PICSimLabScenarioDialog(["part[02].in[01]"], ["pin[19]"], initial_steps=initial)
    assert dialog.get_steps() == [{
        "name": "saved-step",
        "set": [{"object": "part[02].in[01]", "value": "1"}],
        "sync_events": 2,
        "observe": ["pin[19]"],
    }]
    dialog.close()
