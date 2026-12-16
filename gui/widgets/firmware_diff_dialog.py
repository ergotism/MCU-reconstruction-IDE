# gui/widgets/firmware_diff_dialog.py
"""Диалог бинарного diff прошивок и «вычитания пустого скетча» Arduino (Stage 6C)."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.analysis.analysis_db import AnalysisDB
from core.analysis.firmware_diff import (
    BinaryDiffReport,
    FunctionDiffReport,
    diff_disasm_functions,
    diff_firmware_files,
)

_MAX_ASM_FILE_BYTES = 32 * 1024 * 1024
_STATUS_LABELS = {
    "user_code": "Пользовательский код",
    "modified": "Изменена",
    "base_exact": "Совпадает с базой",
}


class FirmwareDiffDialog(QDialog):
    """Сравнение двух прошивок по байтам и по функциям ASM."""

    address_selected = Signal(str)
    apply_requested = Signal(object)  # FunctionDiffReport

    def __init__(
        self,
        *,
        target_bin_path: Optional[str | Path] = None,
        target_asm: str = "",
        target_db: Optional[AnalysisDB] = None,
        sram_start: int = 0x0100,
        parent: Optional[QWidget] = None,
    ):
        super().__init__(parent)
        self.setWindowTitle("Сравнение прошивок / Вычитание пустого скетча")
        self.resize(900, 620)
        self._target_asm = target_asm or ""
        self._target_db = target_db
        self._sram_start = int(sram_start)
        self._bin_report: Optional[BinaryDiffReport] = None
        self._fn_report: Optional[FunctionDiffReport] = None

        root = QVBoxLayout(self)

        grid = QGridLayout()
        self.ed_base_bin = QLineEdit()
        self.ed_base_bin.setPlaceholderText("Базовый .hex / .bin (например, пустой скетч или v1)...")
        btn_bb = QPushButton("Обзор...")
        btn_bb.clicked.connect(lambda: self._pick_file(self.ed_base_bin, "Firmware (*.hex *.bin *.ihx);;All (*.*)"))

        self.ed_target_bin = QLineEdit(str(target_bin_path) if target_bin_path else "")
        self.ed_target_bin.setPlaceholderText("Целевой .hex / .bin (текущий проект)...")
        btn_tb = QPushButton("Обзор...")
        btn_tb.clicked.connect(lambda: self._pick_file(self.ed_target_bin, "Firmware (*.hex *.bin *.ihx);;All (*.*)"))

        self.ed_base_asm = QLineEdit()
        self.ed_base_asm.setPlaceholderText("Базовый .asm / .s (для вычитания функций пустого скетча)...")
        btn_ba = QPushButton("Обзор...")
        btn_ba.clicked.connect(lambda: self._pick_file(self.ed_base_asm, "Assembly (*.asm *.s *.S);;All (*.*)"))

        grid.addWidget(QLabel("База (HEX/BIN):"), 0, 0)
        grid.addWidget(self.ed_base_bin, 0, 1)
        grid.addWidget(btn_bb, 0, 2)
        grid.addWidget(QLabel("Цель (HEX/BIN):"), 1, 0)
        grid.addWidget(self.ed_target_bin, 1, 1)
        grid.addWidget(btn_tb, 1, 2)
        grid.addWidget(QLabel("База (ASM):"), 2, 0)
        grid.addWidget(self.ed_base_asm, 2, 1)
        grid.addWidget(btn_ba, 2, 2)
        root.addLayout(grid)

        ctrl = QHBoxLayout()
        self.chk_ignore_ff = QCheckBox("Игнорировать стёртые байты 0xFF")
        self.chk_ignore_ff.setChecked(True)
        self.btn_run = QPushButton("Сравнить")
        self.btn_run.clicked.connect(self.run_diff)
        ctrl.addWidget(self.chk_ignore_ff)
        ctrl.addStretch(1)
        ctrl.addWidget(self.btn_run)
        root.addLayout(ctrl)

        self.summary_box = QPlainTextEdit()
        self.summary_box.setReadOnly(True)
        self.summary_box.setMaximumHeight(96)
        self.summary_box.setPlaceholderText("Выберите базовый файл (.hex/.bin и/или .asm) и нажмите «Сравнить».")
        root.addWidget(self.summary_box)

        self.tabs = QTabWidget()

        # Вкладка 1: функции
        fn_tab = QWidget()
        fn_lay = QVBoxLayout(fn_tab)
        frow = QHBoxLayout()
        frow.addWidget(QLabel("Показать:"))
        self.cmb_filter = QComboBox()
        self.cmb_filter.addItem("Все функции", "all")
        self.cmb_filter.addItem("Только пользовательский код", "user_code")
        self.cmb_filter.addItem("Изменённые", "modified")
        self.cmb_filter.addItem("Совпавшие с базой", "base_exact")
        self.cmb_filter.currentIndexChanged.connect(self._populate_fn_table)
        self.btn_apply = QPushButton("Отметить теги в AnalysisDB [auto]")
        self.btn_apply.setEnabled(False)
        self.btn_apply.clicked.connect(self._emit_apply)
        frow.addWidget(self.cmb_filter)
        frow.addStretch(1)
        frow.addWidget(self.btn_apply)
        fn_lay.addLayout(frow)

        self.tbl_fns = QTableWidget(0, 6)
        self.tbl_fns.setHorizontalHeaderLabels(["Адрес", "Функция", "Инстр.", "Статус", "База", "Сходство"])
        self.tbl_fns.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tbl_fns.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl_fns.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.tbl_fns.horizontalHeader().setStretchLastSection(True)
        self.tbl_fns.cellDoubleClicked.connect(self._on_fn_dblclick)
        fn_lay.addWidget(self.tbl_fns)
        self.tabs.addTab(fn_tab, "Функции (вычитание)")

        # Вкладка 2: бинарные регионы
        bin_tab = QWidget()
        bin_lay = QVBoxLayout(bin_tab)
        self.tbl_bins = QTableWidget(0, 6)
        self.tbl_bins.setHorizontalHeaderLabels(["Начало", "Конец", "Длина (Б)", "Тип", "База (hex)", "Цель (hex)"])
        self.tbl_bins.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tbl_bins.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl_bins.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.tbl_bins.horizontalHeader().setStretchLastSection(True)
        self.tbl_bins.cellDoubleClicked.connect(self._on_bin_dblclick)
        bin_lay.addWidget(self.tbl_bins)
        self.tabs.addTab(bin_tab, "Бинарные регионы")

        root.addWidget(self.tabs, 1)

        foot = QHBoxLayout()
        foot.addStretch(1)
        btn_close = QPushButton("Закрыть")
        btn_close.clicked.connect(self.accept)
        foot.addWidget(btn_close)
        root.addLayout(foot)

    def _pick_file(self, target_edit: QLineEdit, flt: str) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Выбор файла", "", flt)
        if path:
            target_edit.setText(path)

    def run_diff(self) -> None:
        base_bin = self.ed_base_bin.text().strip()
        targ_bin = self.ed_target_bin.text().strip()
        base_asm_path = self.ed_base_asm.text().strip()
        if not base_bin and not base_asm_path:
            QMessageBox.information(self, "Сравнение", "Укажите хотя бы один базовый файл (.hex/.bin или .asm).")
            return

        notes: list[str] = []
        self._bin_report = None
        self._fn_report = None

        if base_bin and targ_bin:
            try:
                self._bin_report = diff_firmware_files(
                    base_bin, targ_bin, ignore_erased=self.chk_ignore_ff.isChecked()
                )
                notes.append(self._bin_report.format_summary())
            except Exception as exc:
                notes.append(f"Ошибка бинарного diff: {exc}")
        elif base_bin and not targ_bin:
            notes.append("Для бинарного diff также укажите целевой .hex/.bin.")

        if base_asm_path:
            if not self._target_asm.strip():
                notes.append("Для сравнения функций сначала дизассемблируйте целевую прошивку.")
            else:
                try:
                    p = Path(base_asm_path)
                    if p.stat().st_size > _MAX_ASM_FILE_BYTES:
                        raise ValueError("Файл базового ASM превышает 32 МБ.")
                    base_asm = p.read_text(encoding="utf-8", errors="replace")
                    self._fn_report = diff_disasm_functions(
                        base_asm,
                        self._target_asm,
                        base_label=p.name,
                        target_label="текущий проект",
                        target_db=self._target_db,
                        sram_start=self._sram_start,
                    )
                    notes.append(self._fn_report.format_summary())
                except Exception as exc:
                    notes.append(f"Ошибка сравнения функций: {exc}")

        self.summary_box.setPlainText("\n\n".join(notes))
        self._populate_fn_table()
        self._populate_bin_table()
        self.btn_apply.setEnabled(self._fn_report is not None and bool(self._fn_report.entries))
        if self._fn_report is None and self._bin_report is not None:
            self.tabs.setCurrentIndex(1)

    def _populate_fn_table(self) -> None:
        self.tbl_fns.setRowCount(0)
        if self._fn_report is None:
            return
        flt = str(self.cmb_filter.currentData() or "all")
        rows = [e for e in self._fn_report.entries if flt == "all" or e.status == flt]
        self.tbl_fns.setRowCount(len(rows))
        for r, ent in enumerate(rows):
            self.tbl_fns.setItem(r, 0, QTableWidgetItem(ent.address_hex))
            self.tbl_fns.setItem(r, 1, QTableWidgetItem(ent.name))
            self.tbl_fns.setItem(r, 2, QTableWidgetItem(str(ent.insn_count)))
            self.tbl_fns.setItem(r, 3, QTableWidgetItem(_STATUS_LABELS.get(ent.status, ent.status)))
            self.tbl_fns.setItem(r, 4, QTableWidgetItem(f"{ent.matched_base_name} ({ent.matched_base_addr})" if ent.matched_base_name else ""))
            self.tbl_fns.setItem(r, 5, QTableWidgetItem(f"{ent.similarity * 100:.0f}%" if ent.similarity else "—"))

    def _populate_bin_table(self) -> None:
        self.tbl_bins.setRowCount(0)
        if self._bin_report is None:
            return
        regs = self._bin_report.regions
        self.tbl_bins.setRowCount(len(regs))
        for r, rg in enumerate(regs):
            self.tbl_bins.setItem(r, 0, QTableWidgetItem(f"0x{rg.start:04X}"))
            self.tbl_bins.setItem(r, 1, QTableWidgetItem(f"0x{rg.end:04X}"))
            self.tbl_bins.setItem(r, 2, QTableWidgetItem(str(rg.length)))
            self.tbl_bins.setItem(r, 3, QTableWidgetItem(rg.kind))
            self.tbl_bins.setItem(r, 4, QTableWidgetItem(rg.preview_base))
            self.tbl_bins.setItem(r, 5, QTableWidgetItem(rg.preview_target))

    def _on_fn_dblclick(self, row: int, _col: int) -> None:
        it = self.tbl_fns.item(row, 0)
        if it and it.text():
            self.address_selected.emit(it.text())

    def _on_bin_dblclick(self, row: int, _col: int) -> None:
        it = self.tbl_bins.item(row, 0)
        if it and it.text():
            self.address_selected.emit(it.text())

    def _emit_apply(self) -> None:
        if self._fn_report is not None:
            self.apply_requested.emit(self._fn_report)
