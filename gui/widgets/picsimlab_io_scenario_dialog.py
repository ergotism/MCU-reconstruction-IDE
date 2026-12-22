"""Form-based editor for explicit PICSimLab I/O scenarios."""
from __future__ import annotations

from typing import Any, Sequence

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox, QDialog, QDialogButtonBox, QFormLayout, QGroupBox, QHBoxLayout,
    QLabel, QLineEdit, QMessageBox, QPushButton, QScrollArea, QSpinBox,
    QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)


class _StepEditor(QGroupBox):
    def __init__(self, index: int, inputs: Sequence[str], outputs: Sequence[str], parent=None):
        super().__init__(f"Шаг {index}", parent)
        self.input_options = list(inputs)
        self.output_options = list(outputs)
        root = QVBoxLayout(self)
        form = QFormLayout()
        self.name_edit = QLineEdit(f"step-{index}")
        self.sync_spin = QSpinBox()
        self.sync_spin.setRange(0, 10000)
        self.sync_spin.setValue(1)
        self.sync_spin.setToolTip("Число событий sync PICSimLab, не такты AVR.")
        form.addRow("Имя шага:", self.name_edit)
        form.addRow("События синхронизации:", self.sync_spin)
        root.addLayout(form)

        self.input_table = QTableWidget(0, 2)
        self.input_table.setHorizontalHeaderLabels(["Объект входа", "Значение"])
        self.input_table.horizontalHeader().setStretchLastSection(True)
        input_buttons = QHBoxLayout()
        add_input = QPushButton("Добавить вход")
        remove_input = QPushButton("Удалить выбранный")
        add_input.clicked.connect(lambda: self._add_row(self.input_table, self.input_options, is_input=True))
        remove_input.clicked.connect(lambda: self._remove_row(self.input_table))
        input_buttons.addWidget(add_input)
        input_buttons.addWidget(remove_input)
        root.addWidget(QLabel("Входы, которые IDE задаст перед считыванием:"))
        root.addWidget(self.input_table)
        root.addLayout(input_buttons)

        self.output_table = QTableWidget(0, 1)
        self.output_table.setHorizontalHeaderLabels(["Объект выхода для наблюдения"])
        self.output_table.horizontalHeader().setStretchLastSection(True)
        output_buttons = QHBoxLayout()
        add_output = QPushButton("Добавить наблюдаемый выход")
        remove_output = QPushButton("Удалить выбранный")
        add_output.clicked.connect(lambda: self._add_row(self.output_table, self.output_options, is_input=False))
        remove_output.clicked.connect(lambda: self._remove_row(self.output_table))
        output_buttons.addWidget(add_output)
        output_buttons.addWidget(remove_output)
        root.addWidget(QLabel("Выходы, которые IDE сравнит между HEX-файлами:"))
        root.addWidget(self.output_table)
        root.addLayout(output_buttons)
        self.remove_button = QPushButton("Удалить этот шаг")
        root.addWidget(self.remove_button)

        self._add_row(self.input_table, self.input_options, is_input=True)
        self._add_row(self.output_table, self.output_options, is_input=False)

    @staticmethod
    def _remove_row(table: QTableWidget) -> None:
        row = table.currentRow()
        if row >= 0:
            table.removeRow(row)

    def _add_row(self, table: QTableWidget, options: Sequence[str], *, is_input: bool) -> None:
        row = table.rowCount()
        table.insertRow(row)
        combo = QComboBox()
        combo.addItem("— выберите объект —", "")
        for obj in options:
            combo.addItem(obj, obj)
        table.setCellWidget(row, 0, combo)
        if is_input:
            value = QLineEdit("0")
            value.setPlaceholderText("например 0, 1 или аналоговое значение")
            table.setCellWidget(row, 1, value)

    def to_dict(self) -> dict[str, Any]:
        name = self.name_edit.text().strip()
        if not name:
            raise ValueError("У каждого шага должно быть имя.")
        set_items = []
        for row in range(self.input_table.rowCount()):
            combo = self.input_table.cellWidget(row, 0)
            value_edit = self.input_table.cellWidget(row, 1)
            obj = str(combo.currentData() or "")
            value = value_edit.text().strip()
            if not obj:
                raise ValueError(f"Шаг {name!r}: выберите объект для каждой строки входов или удалите пустую строку.")
            if not value:
                raise ValueError(f"Шаг {name!r}: задайте значение входа {obj}.")
            set_items.append({"object": obj, "value": value})

        observe = []
        for row in range(self.output_table.rowCount()):
            combo = self.output_table.cellWidget(row, 0)
            obj = str(combo.currentData() or "")
            if not obj:
                raise ValueError(f"Шаг {name!r}: выберите объект для каждой строки выходов или удалите пустую строку.")
            observe.append(obj)
        if not observe:
            raise ValueError(f"Шаг {name!r}: добавьте хотя бы один выход для наблюдения.")
        return {
            "name": name,
            "set": set_items,
            "sync_events": int(self.sync_spin.value()),
            "observe": observe,
        }

    def load_dict(self, data: dict[str, Any]) -> None:
        self.name_edit.setText(str(data.get("name", self.name_edit.text())))
        self.sync_spin.setValue(int(data.get("sync_events", 1)))
        self.input_table.setRowCount(0)
        self.output_table.setRowCount(0)
        for item in data.get("set", []):
            self._add_row(self.input_table, self.input_options, is_input=True)
            row = self.input_table.rowCount() - 1
            combo = self.input_table.cellWidget(row, 0)
            combo.setCurrentIndex(max(0, combo.findData(str(item.get("object", "")))))
            self.input_table.cellWidget(row, 1).setText(str(item.get("value", "0")))
        for obj in data.get("observe", []):
            self._add_row(self.output_table, self.output_options, is_input=False)
            row = self.output_table.rowCount() - 1
            combo = self.output_table.cellWidget(row, 0)
            combo.setCurrentIndex(max(0, combo.findData(str(obj))))


class PICSimLabScenarioDialog(QDialog):
    def __init__(
        self,
        input_objects: Sequence[str],
        output_objects: Sequence[str],
        initial_steps: Sequence[dict[str, Any]] = (),
        parent=None,
    ):
        super().__init__(parent)
        self.setWindowTitle("Сценарий I/O для PICSimLab")
        self.resize(900, 760)
        self._input_objects = list(input_objects)
        self._output_objects = list(output_objects)
        root = QVBoxLayout(self)
        help_text = (
            "Сценарий выполняется одинаково на исходном и реконструированном HEX. "
            "Выберите входы и задайте их значения, затем выберите выходы для сравнения. "
            "События sync — синхронизации PICSimLab, не такты AVR. Начните с одного простого шага; "
            "добавляйте все входы, влияющие на результат."
        )
        help_label = QLabel(help_text)
        help_label.setWordWrap(True)
        root.addWidget(help_label)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.steps_container = QWidget()
        self.steps_layout = QVBoxLayout(self.steps_container)
        self.steps_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.scroll.setWidget(self.steps_container)
        root.addWidget(self.scroll, 1)

        self.step_editors: list[_StepEditor] = []
        add_step = QPushButton("Добавить шаг сценария")
        add_step.clicked.connect(lambda: self.add_step())
        root.addWidget(add_step)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self._accept_if_valid)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

        if initial_steps:
            for index, data in enumerate(initial_steps, 1):
                editor = self.add_step()
                editor.load_dict(data)
        else:
            self.add_step()

    def add_step(self) -> _StepEditor:
        editor = _StepEditor(len(self.step_editors) + 1, [], [])
        # Populate the selected board's live inventory for this row editor.
        # Assigned on dialog construction after the option lists are retained.
        editor.input_options = self._input_objects
        editor.output_options = self._output_objects
        for row in range(editor.input_table.rowCount()):
            combo = editor.input_table.cellWidget(row, 0)
            for obj in editor.input_options:
                combo.addItem(obj, obj)
        for row in range(editor.output_table.rowCount()):
            combo = editor.output_table.cellWidget(row, 0)
            for obj in editor.output_options:
                combo.addItem(obj, obj)
        editor.setParent(self.steps_container)
        self.steps_layout.addWidget(editor)
        self.step_editors.append(editor)
        editor.remove_button.clicked.connect(lambda _checked=False, item=editor: self.remove_step(item))
        return editor

    def remove_step(self, editor: _StepEditor) -> None:
        if len(self.step_editors) <= 1:
            QMessageBox.information(self, "Сценарий I/O", "В сценарии должен остаться хотя бы один шаг.")
            return
        if editor not in self.step_editors:
            return
        self.step_editors.remove(editor)
        self.steps_layout.removeWidget(editor)
        editor.deleteLater()
        for index, item in enumerate(self.step_editors, 1):
            item.setTitle(f"Шаг {index}")

    def _accept_if_valid(self) -> None:
        try:
            self.get_steps()
        except Exception as exc:
            QMessageBox.warning(self, "Некорректный сценарий", str(exc))
            return
        self.accept()

    def get_steps(self) -> list[dict[str, Any]]:
        if not self.step_editors:
            raise ValueError("Добавьте хотя бы один шаг.")
        return [editor.to_dict() for editor in self.step_editors]
