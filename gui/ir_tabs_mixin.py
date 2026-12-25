"""Вкладки «ASM-скелет» и «IR-скелет» правой панели и генерация C++ из IR."""
from __future__ import annotations

import re

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.analysis.ir_cpp_emitter import CppEmitResult, emit_cpp
from core.analysis.ir_behavioral_cpp import emit_behavioral_cpp
from core.analysis.ir_exact_emitter import emit_exact_cpp
from core.analysis.ir_listing import render_asm_skeleton, render_ir_listing
from core.analysis.ir_program import IRProgram, build_ir_program
from core.i18n import tr
from gui.highlighters import AsmHighlighter
from gui.widgets.code_editor import CodeEditor, FindReplaceBar

ASM_SKELETON_TAB, IR_SKELETON_TAB, CPP_TAB = 0, 1, 2


class IrTabsMixin:
    """Скелеты строятся только по кнопке из текущего ASM."""

    def _make_skeleton_page(self, theme_name: str, buttons: list) -> tuple:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        header = QHBoxLayout()
        header.setContentsMargins(4, 2, 6, 2)
        header.setSpacing(4)
        status = QLabel()
        status.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        for button in buttons[:3]:
            button.setStyleSheet("padding: 1px 6px; font-size: 11px;")
            header.addWidget(button)
        header.addWidget(status, 1)
        layout.addLayout(header)
        if len(buttons) > 3:
            extra = QHBoxLayout()
            extra.setContentsMargins(4, 0, 6, 0)
            for button in buttons[3:]:
                button.setStyleSheet("padding: 1px 6px; font-size: 11px;")
                extra.addWidget(button)
            extra.addStretch(1)
            layout.addLayout(extra)
        editor = CodeEditor(theme_name=theme_name, comment_prefix=";")
        editor.setReadOnly(True)
        editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        find_bar = FindReplaceBar(editor, page)
        layout.addWidget(find_bar)
        editor.find_requested.connect(lambda _replace, bar=find_bar: bar.open_bar(replace=False))
        editor.goto_requested.connect(self._jump_from_skeleton)
        highlighter = AsmHighlighter(editor.document(), theme_name=theme_name)
        layout.addWidget(editor, 1)
        return page, editor, find_bar, highlighter, status

    def _build_right_tabs(self, cpp_page: QWidget, theme_name: str) -> QTabWidget:
        self.btn_build_asm_skeleton = QPushButton(tr("btn_build_skeletons"))
        self.btn_build_asm_skeleton.clicked.connect(lambda _=False: self.action_build_skeletons(ASM_SKELETON_TAB))
        self.btn_build_ir_skeleton = QPushButton(tr("btn_build_skeletons"))
        self.btn_build_ir_skeleton.clicked.connect(lambda _=False: self.action_build_skeletons(IR_SKELETON_TAB))
        self.btn_cpp_from_ir = QPushButton(tr("btn_cpp_from_ir"))
        self.btn_cpp_from_ir.clicked.connect(lambda _=False: self.action_generate_cpp_from_ir())
        self.btn_cpp_exact = QPushButton(tr("btn_cpp_exact"))
        self.btn_cpp_exact.clicked.connect(lambda _=False: self.action_generate_cpp_exact())
        self.btn_cpp_io = QPushButton(tr("btn_cpp_io"))
        self.btn_cpp_io.clicked.connect(lambda _=False: self.action_generate_cpp_io())
        self._set_cpp_button_tips()

        asm_page, self.asm_skeleton_editor, self.asm_skeleton_find_bar, self.asm_skeleton_highlighter, \
            self.lbl_asm_skeleton = self._make_skeleton_page(theme_name, [self.btn_build_asm_skeleton])
        ir_page, self.ir_skeleton_editor, self.ir_skeleton_find_bar, self.ir_skeleton_highlighter, \
            self.lbl_ir_skeleton = self._make_skeleton_page(
                theme_name, [self.btn_build_ir_skeleton, self.btn_cpp_from_ir, self.btn_cpp_exact,
                             self.btn_cpp_io])
        self._skeleton_source: tuple | None = None
        self._skeleton_status_timer = QTimer(self)
        self._skeleton_status_timer.setSingleShot(True)
        self._skeleton_status_timer.setInterval(250)
        self._skeleton_status_timer.timeout.connect(self._update_skeleton_status)
        self.asm_editor.textChanged.connect(self._skeleton_status_timer.start)

        self.right_tabs = QTabWidget()
        self.right_tabs.setUsesScrollButtons(True)
        self.right_tabs.setMinimumWidth(260)
        self.right_tabs.addTab(asm_page, tr("tab_asm_skeleton"))
        self.right_tabs.addTab(ir_page, tr("tab_ir_skeleton"))
        self.right_tabs.addTab(cpp_page, tr("tab_cpp"))
        self.right_tabs.setCurrentIndex(CPP_TAB)
        self._pipeline_actions.extend([self.btn_cpp_from_ir, self.btn_cpp_exact, self.btn_cpp_io])
        self._clear_skeletons()
        return self.right_tabs

    def _set_cpp_button_tips(self) -> None:
        self.btn_cpp_from_ir.setToolTip(tr("tip_cpp_from_ir"))
        self.btn_cpp_exact.setToolTip(tr("tip_cpp_exact"))
        self.btn_cpp_io.setToolTip(tr("tip_cpp_io"))

    def _show_cpp_tab(self) -> None:
        self.right_tabs.setCurrentIndex(CPP_TAB)

    def _retranslate_right_tabs(self) -> None:
        self.right_tabs.setTabText(ASM_SKELETON_TAB, tr("tab_asm_skeleton"))
        self.right_tabs.setTabText(IR_SKELETON_TAB, tr("tab_ir_skeleton"))
        self.right_tabs.setTabText(CPP_TAB, tr("tab_cpp"))
        self.btn_build_asm_skeleton.setText(tr("btn_build_skeletons"))
        self.btn_build_ir_skeleton.setText(tr("btn_build_skeletons"))
        self.btn_cpp_from_ir.setText(tr("btn_cpp_from_ir"))
        self.btn_cpp_exact.setText(tr("btn_cpp_exact"))
        self.btn_cpp_io.setText(tr("btn_cpp_io"))
        self._set_cpp_button_tips()
        self._update_skeleton_status()

    def _apply_skeleton_theme(self, theme_name: str) -> None:
        for editor in (self.asm_skeleton_editor, self.ir_skeleton_editor):
            editor.apply_theme(theme_name)
        self.asm_skeleton_highlighter.set_theme(theme_name)
        self.ir_skeleton_highlighter.set_theme(theme_name)

    def _clear_skeletons(self) -> None:
        self._skeleton_source = None
        self.asm_skeleton_editor.clear()
        self.ir_skeleton_editor.clear()
        self.asm_skeleton_editor.setPlaceholderText(tr("ph_skeletons"))
        self.ir_skeleton_editor.setPlaceholderText(tr("ph_skeletons"))
        self._update_skeleton_status()

    def _skeleton_key(self) -> tuple:
        return (self._get_raw_asm(), self.current_mcu, self.current_f_cpu)

    def _update_skeleton_status(self) -> None:
        if self._skeleton_source is None:
            text = ""
        elif self._skeleton_source != self._skeleton_key():
            text = tr("lbl_skeleton_stale")
        else:
            text = tr("lbl_skeleton_current")
        self.lbl_asm_skeleton.setText(text)
        self.lbl_ir_skeleton.setText(text)

    def _function_names_for_analysis(self) -> tuple[dict, dict]:
        """Имена функций для кода и отдельно гипотезы слоя [AUTO] для скелетов."""
        # Эвристические имена слоя [AUTO] в код не попадают, только пометкой в скелетах.
        names, hypotheses = {}, {}
        for address in self.analysis_db.functions:
            try:
                key = int(address, 16)
            except ValueError:
                continue
            names[key] = str(self.analysis_db.resolve_function_name(address, hidden_layers=("auto",))["name"])
            resolved = self.analysis_db.resolve_function_name(address)
            if resolved["layer"] == "auto":
                hypotheses[key] = str(resolved["name"])
        return names, hypotheses

    def _build_ir(self) -> tuple[IRProgram, CppEmitResult] | None:
        """Строит IR из текущего ASM и обновляет обе вкладки скелетов."""
        raw_asm = self._get_raw_asm()
        names, hypotheses = self._function_names_for_analysis()
        try:
            program = build_ir_program(
                raw_asm, mcu_type=self.current_mcu, f_cpu=self.current_f_cpu, function_names=names
            )
            result = emit_cpp(program)
        except ValueError as exc:
            QMessageBox.information(self, tr("tab_ir_skeleton"), str(exc))
            return None
        except Exception as exc:
            QMessageBox.critical(self, tr("tab_ir_skeleton"), str(exc))
            return None
        self.asm_skeleton_editor.setPlainText(render_asm_skeleton(program, hypotheses))
        self.ir_skeleton_editor.setPlainText(
            render_ir_listing(program, result.unsupported, result.problems, hypotheses)
        )
        self._skeleton_source = (raw_asm, self.current_mcu, self.current_f_cpu)
        self._update_skeleton_status()
        return program, result

    def _jump_from_skeleton(self, token: str) -> None:
        match = re.fullmatch(r"L_([0-9A-F]{4,6})", token)
        self._jump_to_asm_target(f"0x{match.group(1)}" if match else token)

    def action_build_skeletons(self, show_tab: int = ASM_SKELETON_TAB) -> None:
        if self._build_ir() is None:
            return
        self.right_tabs.setCurrentIndex(show_tab)
        self.statusBar().showMessage(tr("status_skeletons_built"))

    def action_generate_cpp_from_ir(self) -> None:
        built = self._build_ir()
        if built is None:
            return
        program, result = built
        if not result.ok:
            reasons = result.problems + [
                f"0x{address:04X} {program.records[address]['mnemonic']}: {why}"
                for address, why in result.unsupported.items()
            ]
            self.right_tabs.setCurrentIndex(IR_SKELETON_TAB)
            QMessageBox.warning(
                self, tr("btn_cpp_from_ir"),
                f"C++ не сгенерирован: часть прошивки нельзя перевести без изменения поведения.\n\n"
                f"{_bullet_list(reasons)}\n\nИсходные инструкции без перевода даёт кнопка "
                f"«{tr('btn_cpp_exact')}».",
            )
            return
        self._insert_ir_cpp(result.code, tr("status_cpp_from_ir"))

    def action_generate_cpp_io(self) -> None:
        """Show an I/O-oriented, still unverified view of the ordinary IR C++."""
        built = self._build_ir()
        if built is None:
            return
        program, emitted = built
        result = emit_behavioral_cpp(program, emitted)
        if not result.ok:
            self.right_tabs.setCurrentIndex(IR_SKELETON_TAB)
            QMessageBox.warning(self, tr("btn_cpp_io"),
                                f"I/O C++ не сгенерирован.\n\n{_bullet_list(list(result.problems))}\n\n"
                                "Отсутствие преобразования не является I/O-проверкой.")
            return
        self._insert_ir_cpp(result.code, tr("status_cpp_io"))

    def action_generate_cpp_exact(self) -> None:
        """Точный вариант: генерация здесь, проверка сборкой — в фоне."""
        built = self._build_ir()
        if built is None:
            return
        program, _ = built
        raw_asm = self._get_raw_asm()
        try:
            result = emit_exact_cpp(program, raw_asm)
        except Exception as exc:
            QMessageBox.critical(self, tr("btn_cpp_exact"), str(exc))
            return
        if not result.ok:
            QMessageBox.warning(
                self, tr("btn_cpp_exact"), f"Точный C++ не сгенерирован.\n\n{_bullet_list(result.problems)}")
            return
        self._start_worker(
            "cpp_exact", tr("status_cpp_exact_progress"), program=program, raw_asm=raw_asm,
            result=result, compiler=self.compiler, source=self._skeleton_key(),
        )

    def _on_cpp_exact(self, result, source: tuple) -> None:
        if source != self._skeleton_key():
            self.statusBar().showMessage(tr("lbl_skeleton_stale"))
            QMessageBox.warning(
                self, tr("btn_cpp_exact"),
                "Пока шла проверка, ASM или МК изменились. Нажмите кнопку ещё раз.")
            return
        code = result.code
        if result.verified is False:
            answer = QMessageBox.warning(
                self, tr("btn_cpp_exact"),
                "Проверка не пройдена: сборка не даёт байты прошивки, поэтому код может вести "
                f"себя иначе.\n\n{result.verify_note}\n\nВставить его всё равно?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                self.statusBar().showMessage(result.verify_note)
                return
        if not result.verified:
            code = f"// ВНИМАНИЕ: сборкой не проверено, байты могут отличаться от прошивки.\n{code}"
        self._insert_ir_cpp(code, f"{tr('status_cpp_exact')} {result.verify_note}".strip())

    def _insert_ir_cpp(self, code: str, status: str) -> None:
        current = self.cpp_editor.toPlainText()
        if current.strip() and self._without_inserted_pins(current) != code:
            answer = QMessageBox.question(
                self, "Заменить код в редакторе C++?",
                f"В редакторе C++ уже есть код. Заменить его кодом из IR?\n{self._cpp_backup_hint('ir')}",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        backup = self._backup_cpp_before_replace(code, "ir")
        if backup is None:
            QMessageBox.warning(
                self, tr("btn_cpp_from_ir"),
                "Не удалось сохранить копию текущего кода, поэтому редактор не изменён.",
            )
            return
        self.cpp_editor.setPlainText(code)
        self._refresh_cpp_outline()
        self._show_cpp_tab()
        note = f"{status} Прежний код: {backup}." if backup else status
        self.statusBar().showMessage(note)
        self._request_pin_list(note=note)


def _bullet_list(reasons: list) -> str:
    """Первые 15 причин отказа для диалога."""
    shown = "\n".join(f"• {reason}" for reason in reasons[:15])
    if len(reasons) > 15:
        shown += f"\n… ещё {len(reasons) - 15} (см. вкладку IR-скелет)"
    return shown
