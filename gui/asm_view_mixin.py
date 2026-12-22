"""Методы ASM-редактора MainWindow: оверлей, навигация, закладки и аннотации."""
from __future__ import annotations

import os
from pathlib import Path

from PySide6.QtWidgets import QFileDialog, QInputDialog, QMenu, QMessageBox

from core.analysis.analysis_db import normalize_address
from core.analysis.avr_hardware_defs import get_hardware_defs
from core.analysis.code_tools import (
    extract_asm_label,
    extract_asm_line_address,
    find_asm_symbol_line,
)
from core.config_manager import config
from gui.widgets.xrefs_dialog import XrefsDialog


class AsmViewMixin:
    """Методы ASM-редактора MainWindow: оверлей, навигация, закладки и аннотации."""

    def _get_raw_asm(self) -> str:
        if self._overlay_enabled:
            return self._raw_asm_cache
        return self.asm_editor.toPlainText()

    def _render_asm_overlay(self, raw_asm: str) -> str:
        io_map: dict[int, str] | None = None
        mem_map: dict[int, str] | None = None
        if self._asm_substitute:
            tc_bin = self.toolchain.avr_gcc.parent if self.toolchain and self.toolchain.avr_gcc else None
            hw = get_hardware_defs(self.current_mcu, board_id=self.current_board_id, toolchain_bin_dir=tc_bin)
            if hw is not None:
                io_map, mem_map = hw.to_register_maps()
        hidden = ("auto",) if self._asm_hide_auto else ()
        return self.analysis_db.render_annotated_asm(
            raw_asm,
            verbosity=self._asm_verbosity,  # type: ignore[arg-type]
            substitute_operands=self._asm_substitute,
            hidden_layers=hidden,
            io_register_map=io_map,
            mem_register_map=mem_map,
        )

    def _sync_asm_bookmarks(self) -> None:
        bm_addrs = set(self.analysis_db.list_bookmarks())
        if not bm_addrs:
            self.asm_editor.set_bookmarks(set())
            return
        lines: set[int] = set()
        for idx, line in enumerate(self.asm_editor.toPlainText().splitlines(), start=1):
            addr = extract_asm_line_address(line)
            if addr is not None and addr in bm_addrs:
                lines.add(idx)
        self.asm_editor.set_bookmarks(lines)

    def _set_raw_asm(self, text: str) -> None:
        self._raw_asm_cache = text
        self._nav_back.clear()
        self._nav_forward.clear()
        self._update_nav_buttons()
        if self._overlay_enabled:
            self.asm_editor.setReadOnly(True)
            self.asm_editor.setPlainText(self._render_asm_overlay(text))
        else:
            self.asm_editor.setReadOnly(False)
            self.asm_editor.setPlainText(text)
        self._sync_asm_bookmarks()

    def _current_asm_anchor(self) -> tuple[str | None, int]:
        cursor = self.asm_editor.textCursor()
        line_no = cursor.blockNumber() + 1
        line_text = cursor.block().text()
        addr = extract_asm_line_address(line_text)
        return addr, line_no

    def _restore_asm_anchor(self, addr: str | None, fallback_line: int) -> None:
        if addr is not None:
            found = find_asm_symbol_line(self.asm_editor.toPlainText(), addr)
            if found is not None:
                self.asm_editor.goto_line(found)
                return
        self.asm_editor.goto_line(fallback_line)

    def _on_overlay_toggled(self, checked: bool) -> None:
        anchor_addr, anchor_line = self._current_asm_anchor()
        self.cmb_verbosity.setEnabled(checked)
        self.chk_substitute.setEnabled(checked)
        self.chk_hide_auto.setEnabled(checked)
        if checked and not self._overlay_enabled:
            self._raw_asm_cache = self.asm_editor.toPlainText()
            self._overlay_enabled = True
            self.asm_editor.setReadOnly(True)
            self.asm_editor.setPlainText(self._render_asm_overlay(self._raw_asm_cache))
            self._restore_asm_anchor(anchor_addr, anchor_line)
            self._sync_asm_bookmarks()
        elif not checked and self._overlay_enabled:
            self._overlay_enabled = False
            self.asm_editor.setReadOnly(False)
            self.asm_editor.setPlainText(self._raw_asm_cache)
            self._restore_asm_anchor(anchor_addr, anchor_line)
            self._sync_asm_bookmarks()

    def _on_asm_view_options_changed(self) -> None:
        self._asm_verbosity = str(self.cmb_verbosity.currentData() or "compact")
        self._asm_substitute = bool(self.chk_substitute.isChecked())
        self._asm_hide_auto = bool(self.chk_hide_auto.isChecked())
        if self._overlay_enabled:
            anchor_addr, anchor_line = self._current_asm_anchor()
            self.asm_editor.setPlainText(self._render_asm_overlay(self._raw_asm_cache))
            self._restore_asm_anchor(anchor_addr, anchor_line)
            self._sync_asm_bookmarks()

    def _push_asm_nav(self, line_no: int) -> None:
        if line_no <= 0:
            return
        if not self._nav_back or self._nav_back[-1] != line_no:
            self._nav_back.append(line_no)
            if len(self._nav_back) > 100:
                self._nav_back = self._nav_back[-100:]
        self._nav_forward.clear()
        self._update_nav_buttons()

    def _update_nav_buttons(self) -> None:
        if hasattr(self, "btn_nav_back"):
            self.btn_nav_back.setEnabled(bool(self._nav_back))
            self.btn_nav_fwd.setEnabled(bool(self._nav_forward))

    def _nav_asm_back(self) -> None:
        if not self._nav_back:
            return
        cur = self.asm_editor.textCursor().blockNumber() + 1
        target = self._nav_back.pop()
        self._nav_forward.append(cur)
        self._update_nav_buttons()
        self.left_tabs.setCurrentIndex(0)
        self.asm_editor.goto_line(target)

    def _nav_asm_forward(self) -> None:
        if not self._nav_forward:
            return
        cur = self.asm_editor.textCursor().blockNumber() + 1
        target = self._nav_forward.pop()
        self._nav_back.append(cur)
        self._update_nav_buttons()
        self.left_tabs.setCurrentIndex(0)
        self.asm_editor.goto_line(target)

    def _jump_to_asm_target(self, token: str, *, record_history: bool = True) -> None:
        tok = str(token or "").strip().rstrip(":,;")
        if not tok:
            return
        resolved_token = tok
        for fn in self.analysis_db.functions.values():
            rinfo = self.analysis_db.resolve_function_name(fn.address_hex)
            if tok in (rinfo.get("name"), fn.original_name, fn.address_hex, f"func:{fn.address_hex}"):
                resolved_token = fn.address_hex or fn.original_name
                break
        else:
            sym = self.analysis_db.symbols.get(tok)
            if sym is not None:
                resolved_token = sym.address_hex or sym.original_name
            else:
                for sk, sv in self.analysis_db.symbols.items():
                    rs = self.analysis_db.resolve_symbol(sk)
                    if rs and tok in (rs.get("name"), sv.original_name):
                        resolved_token = sv.address_hex or sv.original_name
                        break
        line_no = find_asm_symbol_line(self.asm_editor.toPlainText(), resolved_token)
        if line_no is None and resolved_token != tok:
            line_no = find_asm_symbol_line(self.asm_editor.toPlainText(), tok)
        if line_no is None:
            self.statusBar().showMessage(f"Символ или адрес не найден в ASM: {tok}")
            return
        if record_history:
            cur = self.asm_editor.textCursor().blockNumber() + 1
            if cur != line_no:
                self._push_asm_nav(cur)
        self.left_tabs.setCurrentIndex(0)
        self.asm_editor.goto_line(line_no)
        self.statusBar().showMessage(f"Переход: {tok} → строка {line_no}")

    def _on_asm_bookmark_toggled(self, line_no: int) -> None:
        if self._analysis_db_busy():
            return
        block = self.asm_editor.document().findBlockByNumber(max(0, line_no - 1))
        if not block.isValid():
            return
        addr = extract_asm_line_address(block.text())
        if addr is None:
            self.statusBar().showMessage("Закладки ставятся на строки с 0x-адресом инструкции.")
            return
        added = self.analysis_db.toggle_bookmark(addr)
        self._persist_analysis_db()
        self._sync_asm_bookmarks()
        self.statusBar().showMessage(f"Закладка {addr} {'добавлена' if added else 'снята'}.")

    def _resolve_symbol_at_asm_cursor(self) -> tuple[str | None, str | None, str]:
        """Возвращает (kind, key_or_addr, display_name) для текущей строки/слова в ASM."""
        cursor = self.asm_editor.textCursor()
        line_text = cursor.block().text()
        word = self.asm_editor.word_under_cursor()
        label = extract_asm_label(line_text)
        addr = extract_asm_line_address(line_text)

        # 1. Проверяем функции (по оригинальному или переименованному имени)
        for candidate in (word, label):
            if not candidate:
                continue
            for fn in self.analysis_db.functions.values():
                rinfo = self.analysis_db.resolve_function_name(fn.address_hex)
                rname = str(rinfo.get("name") or fn.original_name)
                if candidate in (fn.original_name, rname, fn.address_hex):
                    return ("function", fn.address_hex, rname)
            # 2. Проверяем переменные / глобальные символы
            for sk, sv in self.analysis_db.symbols.items():
                if sv.kind == "function":
                    continue
                rs = self.analysis_db.resolve_symbol(sk)
                rname = str((rs or {}).get("name") or sv.original_name)
                if candidate in (sv.original_name, rname, sk):
                    return ("variable", sk, rname)

        # 3. Функция или переменная по адресу строки
        if addr is not None:
            fn = self.analysis_db.functions.get(addr)
            if fn is not None:
                rinfo = self.analysis_db.resolve_function_name(addr)
                return ("function", addr, str(rinfo.get("name") or fn.original_name))
            return ("address", addr, addr)

        return (None, None, "")

    def _on_asm_overlay_shortcut(self, key: str) -> None:
        if key == "N":
            self._asm_rename_at_cursor()
        elif key == ";":
            self._asm_edit_comment_at_cursor("eol")
        elif key == ":":
            self._asm_edit_comment_at_cursor("pre")
        elif key == "X":
            self._asm_show_xrefs_at_cursor()
        elif key == "P":
            self._asm_promote_at_cursor()

    def _show_asm_context_menu(self, pos) -> None:
        menu = QMenu(self)
        kind, key, disp = self._resolve_symbol_at_asm_cursor()
        addr = extract_asm_line_address(self.asm_editor.textCursor().block().text())

        act_rename = menu.addAction(f"Переименовать «{disp or '...'}» (N)")
        act_rename.setEnabled(kind in ("function", "variable"))
        act_rename.triggered.connect(self._asm_rename_at_cursor)

        act_eol = menu.addAction("Комментарий в конце строки (;)")
        act_eol.setEnabled(addr is not None)
        act_eol.triggered.connect(lambda: self._asm_edit_comment_at_cursor("eol"))

        act_pre = menu.addAction("Комментарий перед строкой (:)")
        act_pre.setEnabled(addr is not None)
        act_pre.triggered.connect(lambda: self._asm_edit_comment_at_cursor("pre"))

        act_xrefs = menu.addAction("Перекрёстные ссылки Xrefs (X)")
        act_xrefs.setEnabled(kind is not None or addr is not None)
        act_xrefs.triggered.connect(self._asm_show_xrefs_at_cursor)

        act_bm = menu.addAction("Поставить / снять закладку (Ctrl+B)")
        act_bm.setEnabled(addr is not None)
        act_bm.triggered.connect(lambda: self._on_asm_bookmark_toggled(self.asm_editor.textCursor().blockNumber() + 1))

        act_promote = menu.addAction("Подтвердить имя в слой user (P)")
        act_promote.setEnabled(kind in ("function", "variable"))
        act_promote.triggered.connect(self._asm_promote_at_cursor)

        menu.addSeparator()
        act_cfg = menu.addAction("Показать CFG функции в графе")
        act_cfg.setEnabled(addr is not None or kind == "function")
        act_cfg.triggered.connect(self._asm_show_cfg_at_cursor)

        act_decomp = menu.addAction("Декомпилировать в C (Rizin / rz-ghidra)")
        orig_fw = self.pm.get_original_firmware_path() if self.current_project_dir else None
        act_decomp.setEnabled(addr is not None and orig_fw is not None and orig_fw.is_file())
        act_decomp.triggered.connect(self._asm_decompile_at_cursor)

        menu.addSeparator()
        std_menu = self.asm_editor.createStandardContextMenu()
        for act in std_menu.actions():
            menu.addAction(act)
        menu.exec(self.asm_editor.mapToGlobal(pos))
        std_menu.deleteLater()

    def _asm_rename_at_cursor(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        kind, key, disp = self._resolve_symbol_at_asm_cursor()
        if kind not in ("function", "variable") or not key:
            self.statusBar().showMessage("Поставьте курсор на функцию или переменную (RAM/SRAM).")
            return
        new_name, ok = QInputDialog.getText(
            self,
            "Переименовать символ",
            f"Новое имя для «{key}» (слой user):",
            text=disp,
        )
        if not ok or not new_name.strip():
            return
        try:
            if kind == "function":
                self.analysis_db.set_function_name(key, new_name.strip(), layer="user")
            else:
                sym = self.analysis_db.symbols.get(key)
                if sym is None:
                    return
                self.analysis_db.set_variable_name(
                    sym.original_name,
                    new_name.strip(),
                    scope=sym.scope,
                    kind=sym.kind,
                    var_type=sym.var_type,
                    layer="user",
                )
        except Exception as exc:
            QMessageBox.warning(self, "Ошибка переименования", str(exc))
            return
        self._persist_analysis_db()
        self._refresh_analysis_views()
        self.statusBar().showMessage(f"{key} → {new_name.strip()} [user]")

    def _asm_edit_comment_at_cursor(self, kind: str = "eol") -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        addr = extract_asm_line_address(self.asm_editor.textCursor().block().text())
        if addr is None:
            self.statusBar().showMessage("В текущей строке нет 0x-адреса инструкции.")
            return
        existing_info = self.analysis_db.resolve_comment(addr, kind=kind)
        existing = str((existing_info or {}).get("text") or "")
        title = "Комментарий перед строкой" if kind == "pre" else "Комментарий в конце строки"
        text, ok = QInputDialog.getText(
            self,
            title,
            f"Адрес {addr} (оставьте пустым, чтобы удалить [user]-комментарий):",
            text=existing or "",
        )
        if not ok:
            return
        cleaned = text.strip()
        if not cleaned:
            self.analysis_db.delete_comment(addr, kind=kind, layer="user")
        else:
            self.analysis_db.set_comment(addr, cleaned, kind=kind, layer="user")
        self._persist_analysis_db()
        if not self._overlay_enabled and cleaned:
            self.chk_overlay.setChecked(True)
        else:
            self._refresh_analysis_views()
        self.statusBar().showMessage(f"Комментарий ({kind}) для {addr} обновлён.")

    def _asm_promote_at_cursor(self) -> None:
        kind, key, _ = self._resolve_symbol_at_asm_cursor()
        if kind == "function" and key:
            self.action_promote_symbol(f"func:{key}")
        elif kind == "variable" and key:
            self.action_promote_symbol(key)
        else:
            self.statusBar().showMessage("Курсор не на символе из AnalysisDB.")

    def _asm_show_xrefs_at_cursor(self) -> None:
        kind, key, disp = self._resolve_symbol_at_asm_cursor()
        target_addr: str | None = None
        if kind == "function" and key in self.analysis_db.functions:
            target_addr = self.analysis_db.functions[key].address_hex
        elif kind == "variable" and key in self.analysis_db.symbols:
            target_addr = self.analysis_db.symbols[key].address_hex
        elif kind == "address":
            target_addr = key
        else:
            target_addr = extract_asm_line_address(self.asm_editor.textCursor().block().text())
        if not target_addr:
            self.statusBar().showMessage("Не удалось определить адрес для поиска Xrefs.")
            return
        xrefs = self.analysis_db.get_xrefs(target_addr)
        if not xrefs:
            QMessageBox.information(
                self,
                "Xrefs",
                f"Входящих ссылок на {disp or target_addr} ({target_addr}) не найдено.\n"
                "(Если автоанализ ещё не запускался — нажмите «Автоанализ (без AI)».)",
            )
            return
        dlg = XrefsDialog(disp or target_addr, target_addr, xrefs, parent=self)
        dlg.address_selected.connect(self._jump_to_asm_target)
        dlg.exec()

    def _asm_show_cfg_at_cursor(self) -> None:
        kind, key, _ = self._resolve_symbol_at_asm_cursor()
        target = ""
        if kind == "function" and key in self.analysis_db.functions:
            target = self.analysis_db.functions[key].address_hex
        if not target:
            addr_hex = extract_asm_line_address(self.asm_editor.textCursor().block().text())
            if addr_hex:
                addr_int, _ = normalize_address(addr_hex)
                best = None
                for fn in self.analysis_db.functions.values():
                    if fn.address <= addr_int:
                        if best is None or fn.address > best.address:
                            best = fn
                target = best.address_hex if best is not None else addr_hex
        if not target:
            self.statusBar().showMessage("Не удалось определить функцию для построения CFG.")
            return
        self.graph_widget.set_data(self.analysis_db, self._raw_asm_cache)
        self.graph_widget.show_function_cfg(target)
        self.left_tabs.setCurrentWidget(self.graph_widget)

    def _asm_decompile_at_cursor(self) -> None:
        orig_fw = self.pm.get_original_firmware_path() if self.current_project_dir else None
        if orig_fw is None or not orig_fw.is_file():
            QMessageBox.warning(self, "Внимание", "Сначала откройте проект с оригинальной прошивкой.")
            return
        kind, key, _ = self._resolve_symbol_at_asm_cursor()
        addr_hex = None
        if kind == "function" and key in self.analysis_db.functions:
            addr_hex = self.analysis_db.functions[key].address_hex
        if not addr_hex:
            addr_hex = extract_asm_line_address(self.asm_editor.textCursor().block().text())
        if not addr_hex:
            self.statusBar().showMessage("Не удалось определить адрес функции для декомпиляции.")
            return
        addr_int, _ = normalize_address(addr_hex)
        self._start_worker(
            "rizin_decompile",
            f"Декомпиляция {addr_hex} через Rizin + rz-ghidra...",
            firmware_path=orig_fw,
            address=addr_int,
            mcu_type=self.current_mcu,
            custom_rizin_path=config.get("custom_rizin_path") or None,
        )

    def action_export_renamed_asm(self) -> None:
        raw = self._get_raw_asm()
        if not raw.strip():
            QMessageBox.warning(self, "Внимание", "Нет ASM для экспорта.")
            return
        rendered = self._render_asm_overlay(raw) if self._overlay_enabled else self.analysis_db.export_renamed_asm(raw)[0]
        default_dir = str(self.current_project_dir) if self.current_project_dir else ""
        out_path, _ = QFileDialog.getSaveFileName(
            self,
            "Экспортировать аннотированный ASM",
            os.path.join(default_dir, "firmware_annotated.asm") if default_dir else "firmware_annotated.asm",
            "Assembly (*.asm *.S *.s);;All (*.*)",
        )
        if not out_path:
            return
        try:
            Path(out_path).write_text(rendered, encoding="utf-8")
            self.statusBar().showMessage(f"ASM экспортирован: {out_path}")
        except Exception as exc:
            QMessageBox.critical(self, "Ошибка экспорта", str(exc))
