"""Обработка результатов фоновых задач PipelineWorker в MainWindow."""
from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QInputDialog, QMessageBox

from core.ai.firmware_agent import apply_proposed_changes
from core.analysis.analysis_db import AnalysisDB
from core.analysis.rizin_importer import apply_rizin_analysis, build_decompiled_bundle
from core.i18n import tr
from core.mcu_profiles import get_mcu_profile
from gui.widgets.agent_review_dialog import AgentReviewDialog


class WorkerResultsMixin:
    """Обработка результатов фоновых задач PipelineWorker в MainWindow."""

    def _cpp_backup_hint(self, tag: str) -> str:
        """Что случится с текущим C++ при замене (для диалога подтверждения)."""
        if not self.current_project_dir:
            return "Проект не открыт: прежний код нигде не сохранится."
        return f"Прежний код будет сохранён в reconstructed_src/reconstructed_before_{tag}_*.cpp."

    def _backup_cpp_before_replace(self, new_code: str, tag: str = "ai") -> str | None:
        """Сохраняет текущий C++ перед заменой.

        Возвращает имя файла копии, пустую строку, если сохранять нечего,
        или None, если копию записать не удалось.
        """
        current = self.cpp_editor.toPlainText()
        if not current.strip() or self._without_inserted_pins(current).strip() == new_code.strip():
            return ""
        if not self.current_project_dir:
            return ""
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        name = f"reconstructed_before_{tag}_{stamp}.cpp"
        try:
            self.pm.save_reconstructed_cpp(current, name)
        except (OSError, RuntimeError):
            return None
        return name

    def _on_worker_finished(self, data: dict):
        w_type = data.get("type")
        res = data.get("result") or {}

        if w_type == "cpp_exact":
            self._on_cpp_exact(res, data["source"])

        elif w_type in ("disasm_verify", "reasm_verify"):
            disasm = res.get("disassembly")
            if isinstance(disasm, dict) and "asm_text" in disasm:
                self.disasm_meta = disasm
                prof = get_mcu_profile(self.current_mcu) or {}
                self.analysis_db.sync_from_disassembly(
                    disasm,
                    mcu_type=self.current_mcu,
                    architecture=str(prof.get("architecture", "unknown")),
                )
                self._persist_analysis_db()
                self._set_raw_asm(disasm["asm_text"])
                self._refresh_analysis_views()

            if res.get("success") and res.get("read_only"):
                bname = str(data.get("backend_name") or self.backend.backend_id)
                note = str(res.get("note", ""))
                self.ai_dock.set_v1_read_only(bname, note)
                self._auto_commit(f"Disassemble firmware ({bname})")
                self.statusBar().showMessage(note or f"Дизассемблирование завершено ({bname}, read-only).")
            elif res.get("success") and res.get("verification"):
                v = res["verification"]
                is_exact = bool(v["is_exact_match"])
                self.ai_dock.set_v1_status(
                    is_exact, v["match_percent_bits"], v["sha256_original"]
                )
                try:
                    self.pm.update_verification_status(asm_bit_exact=is_exact)
                except Exception:
                    pass
                commit_label = "Disassemble & verify ASM" if w_type == "disasm_verify" else "Reassemble & verify ASM"
                self._auto_commit(f"{commit_label} ({v['match_percent_bits']:.2f}%)")
                if is_exact:
                    self.statusBar().showMessage(tr("msg_v1_ok"))
                else:
                    self.statusBar().showMessage(
                        f"{tr('msg_v1_fail')} ({v['match_percent_bits']:.2f}%)"
                    )
            else:
                self.statusBar().showMessage("Ошибка дизассемблирования / сборки.")
                QMessageBox.critical(self, "Ошибка", str(res.get("error", "Неизвестная ошибка.")))

        elif w_type == "agent_run":
            run_res = res.get("run")
            if run_res is None:
                return
            self.ai_dock.append_agent_log(run_res.format_trace())
            review_mode = bool(res.get("review", False))
            if run_res.success:
                self.agent_history = list(run_res.updated_history or [])

            if run_res.success and not run_res.read_only and res.get("db_dict"):
                proposed = list(run_res.proposed_changes or [])
                if review_mode and proposed:
                    dlg = AgentReviewDialog(proposed, self)
                    if dlg.exec():
                        selected = dlg.selected_changes()
                        target_layer = "user" if dlg.promote_to_user() else "ai"
                        goal_short = str(res.get("goal") or "")[:50]
                        applied_info = apply_proposed_changes(
                            self.analysis_db,
                            selected,
                            target_layer=target_layer,
                            label=f"AI Agent (reviewed): {goal_short}",
                        )
                        self._persist_analysis_db()
                        self._refresh_analysis_views()
                        self._auto_commit(f"AI Agent: {applied_info['applied']} changes ({target_layer})")
                        self.ai_dock.append_agent_log(
                            f"[Ревью] Применено {applied_info['applied']} из {len(proposed)} правок (слой {target_layer})."
                        )
                        self.statusBar().showMessage(
                            f"Применено {applied_info['applied']} правок агента после ревью."
                        )
                    else:
                        self.ai_dock.append_agent_log("[Ревью] Все предложенные правки отклонены.")
                        self.statusBar().showMessage("Правки AI-агента отклонены пользователем.")
                else:
                    self.analysis_db = AnalysisDB.from_dict(res["db_dict"])
                    self._persist_analysis_db()
                    self._refresh_analysis_views()
                    if run_res.changes_count > 0:
                        self._auto_commit(f"AI Agent: {run_res.changes_count} changes")
                    self.statusBar().showMessage(
                        f"Агент завершил работу: шагов {run_res.steps_used}, "
                        f"изменений {run_res.changes_count} (перекрыто: {run_res.shadowed_count})."
                    )
            elif run_res.success:
                self.statusBar().showMessage(f"Агент завершил анализ (шагов: {run_res.steps_used}).")
            elif run_res.cancelled:
                self.statusBar().showMessage("Запуск агента отменён; изменения откачены.")
            else:
                self.statusBar().showMessage(f"Ошибка агента: {run_res.error}")
                QMessageBox.warning(self, "Ошибка AI-агента", run_res.error)

        elif w_type == "compile_cpp":
            if res.get("success"):
                self._auto_commit("Compile C++ to HEX")
                self.statusBar().showMessage("C++ скомпилирован в HEX.")
                message = (
                    "C++ скомпилирован в .HEX. Это подтверждает успешную сборку, "
                    "но само по себе не доказывает функциональную эквивалентность прошивке."
                )
                used, total = res.get("flash_used"), res.get("flash_size")
                if used is not None and total:
                    message += f"\n\nFlash: {used} из {total} байт."
                    boot = int(res.get("bootloader_size") or 0)
                    if used > total - boot:
                        message += (
                            f" Код заходит в область загрузчика ({boot} байт): "
                            "через бутлоадер такая прошивка не запишется."
                        )
                static_ram = res.get("ram_static_used")
                if static_ram is not None and res.get("ram_size"):
                    message += (f"\nСтатическая SRAM: {static_ram} из {res['ram_size']} байт. "
                                "Стек и динамический heap не измерены; успешная сборка не "
                                "подтверждает безопасность SRAM при выполнении.")
                QMessageBox.information(self, "Компиляция успешна", message)
            else:
                self.statusBar().showMessage("Ошибка компиляции C++.")
                QMessageBox.critical(
                    self,
                    "Build Error",
                    f"Ошибка компиляции:\n{res.get('error')}\n\n"
                    "HEX, не соответствующий текущему коду, не будет использован в проверке I/O.",
                )

        elif w_type == "dump_mcu":
            tmp_path = Path(res["temp_output"]) if res.get("temp_output") else None
            tmp_eeprom = Path(res["temp_eeprom"]) if res.get("temp_eeprom") else None
            dump_res = res.get("dump") or {}
            sec_res = res.get("security")
            eeprom_res = res.get("eeprom")
            touch_warnings = list(res.get("touch_warnings") or [])
            try:
                if dump_res.get("success") and tmp_path and tmp_path.is_file():
                    saved_path, sha256 = self.pm.save_original_firmware(tmp_path)
                    self.current_mcu = str(res.get("mcu_type", self.current_mcu))
                    self._set_mcu_selector(self.current_mcu)
                    if res.get("board_id"):
                        bid = str(res["board_id"])
                        self.current_board_id = None if bid == "custom_avr" else bid
                    if res.get("f_cpu"):
                        self.current_f_cpu = int(res["f_cpu"])
                    else:
                        prof = get_mcu_profile(self.current_mcu) or {}
                        self.current_f_cpu = int(prof.get("f_cpu", self.current_f_cpu))
                    try:
                        self.pm.update_board_settings(
                            mcu_type=self.current_mcu,
                            board_id=self.current_board_id,
                            f_cpu=self.current_f_cpu,
                        )
                    except Exception:
                        pass
                    self._update_backend_status_label()
                    self.analysis_db.firmware_sha256 = sha256
                    self._persist_analysis_db()
                    self.disasm_meta = None
                    self._reload_binary_inspector()
                    lines = [f"{tr('msg_backup_ok')}\n{sha256}", f"Файл: {saved_path.name}"]
                    if isinstance(sec_res, dict) and sec_res.get("success"):
                        sinfo = sec_res.get("security_info") or {}
                        lines.append(f"Lock-биты: {sinfo.get('raw_value')} — {sinfo.get('description')}")
                        fuses = sec_res.get("fuses") or {}
                        if fuses:
                            fuse_str = ", ".join(f"{k}={v}" for k, v in fuses.items())
                            fuse_note = (
                                " (не подтверждены: загрузчик мог вернуть заглушки)"
                                if sec_res.get("fuses_unverified") else ""
                            )
                            lines.append(f"Fuse-биты{fuse_note}: {fuse_str}")
                        for w in sec_res.get("warnings") or []:
                            lines.append(f"⚠ {w}")
                    elif isinstance(sec_res, dict) and sec_res.get("error"):
                        lines.append(f"⚠ Lock/Fuse: {sec_res['error']}")
                    if isinstance(eeprom_res, dict):
                        if eeprom_res.get("success") and tmp_eeprom and tmp_eeprom.is_file():
                            ee_saved, ee_sha = self.pm.save_eeprom_dump(tmp_eeprom)
                            ee_note = "пуста (всё 0xFF)" if eeprom_res.get("is_all_ff") else f"занято {eeprom_res.get('used_bytes')} / {eeprom_res.get('total_bytes')} Б"
                            lines.append(f"EEPROM: сохранена в {ee_saved.name} ({ee_note}), SHA-256: {ee_sha[:16]}...")
                        elif eeprom_res.get("error"):
                            lines.append(f"⚠ EEPROM: {eeprom_res['error']}")
                    for w in touch_warnings + list(dump_res.get("warnings") or []):
                        lines.append(f"⚠ {w}")
                    self.statusBar().showMessage(f"Дамп считан и защищён от перезаписи: {saved_path.name}")
                    QMessageBox.information(self, "Dump OK", "\n\n".join(lines))
                    answer = QMessageBox.question(
                        self,
                        "Следующий шаг",
                        tr("dump_disasm_prompt"),
                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                        QMessageBox.StandardButton.Yes,
                    )
                    self._pending_disasm_after_dump = answer == QMessageBox.StandardButton.Yes
                    # Модальные диалоги крутят вложенный цикл событий: поток дампа уже мог
                    # завершиться, и _cleanup_worker отработал до ответа пользователя.
                    if self._pending_disasm_after_dump and self.worker is None:
                        self._pending_disasm_after_dump = False
                        QTimer.singleShot(0, self.action_disasm_verify)
                else:
                    err = str(dump_res.get("error", "Не удалось считать Flash."))
                    if isinstance(sec_res, dict) and sec_res.get("success"):
                        sinfo = sec_res.get("security_info") or {}
                        if sinfo.get("is_read_protected"):
                            err += f"\n\nLock-биты: {sinfo.get('description')}"
                        for w in sec_res.get("warnings") or []:
                            err += f"\n⚠ {w}"
                    for w in touch_warnings:
                        err += f"\n⚠ {w}"
                    self.statusBar().showMessage("Ошибка чтения прошивки с платы.")
                    QMessageBox.critical(self, "Ошибка чтения МК", err)
            except Exception as exc:
                QMessageBox.critical(self, "Ошибка сохранения дампа", str(exc))
            finally:
                for tp in (tmp_path, tmp_eeprom):
                    if tp is not None:
                        try:
                            tp.unlink(missing_ok=True)
                        except OSError:
                            pass

        elif w_type == "flash_mcu":
            f_res = res.get("flash") or {}
            fname = str(res.get("firmware_name") or "firmware")
            mcu = str(res.get("mcu_type") or self.current_mcu)
            if f_res.get("success"):
                ver_txt = "и верифицирована" if f_res.get("verified") else "(без верификации)"
                lines = [
                    f"Прошивка «{fname}» успешно записана {ver_txt} в {mcu}!",
                    f"Записано байт: {f_res.get('bytes_written', 0)} · порт: {f_res.get('resolved_port')}",
                ]
                for w in f_res.get("warnings") or []:
                    lines.append(f"⚠ {w}")
                self.statusBar().showMessage(f"Прошивка {fname} записана в {mcu}.")
                QMessageBox.information(self, "Flash OK", "\n\n".join(lines))
            else:
                self.statusBar().showMessage("Ошибка записи прошивки во Flash.")
                QMessageBox.critical(self, "Ошибка прошивки МК", str(f_res.get("error", "Неизвестная ошибка.")))

        elif w_type == "ai_reconstruct":
            annotated = res.get("annotated_functions") or []
            if annotated and self.current_project_dir:
                try:
                    self.pm.save_ai_annotations(annotated)
                except Exception:
                    pass
                try:
                    self.analysis_db.import_orchestrator_annotations(annotated)
                    self._persist_analysis_db()
                    self._refresh_analysis_views()
                except Exception:
                    pass

            all_bugs = []
            for f in annotated:
                analysis = f.get("analysis", {})
                if isinstance(analysis, dict):
                    all_bugs.extend(analysis.get("vulnerabilities_and_bugs") or [])
            if all_bugs:
                self.ai_dock.set_bugs(all_bugs)

            cpp_res = res.get("reconstructed_cpp") or {}
            notes_parts = []
            if isinstance(cpp_res, dict) and cpp_res.get("reconstruction_notes"):
                notes_parts.append(str(cpp_res["reconstruction_notes"]))
            summary_txt = res.get("annotations_summary") or ""
            if summary_txt:
                notes_parts.append("=== Аннотации функций и переменных ===\n" + summary_txt)
            if notes_parts:
                self.ai_dock.set_notes("\n\n".join(notes_parts))

            if res.get("success"):
                c_code = cpp_res.get("c_code", "") if isinstance(cpp_res, dict) else ""
                done_message = "AI Реконструкция завершена!"
                if c_code:
                    backup_note = self._backup_cpp_before_replace(c_code)
                    if backup_note is None:
                        self.statusBar().showMessage(
                            "AI-код не применён: не удалось сохранить резервную копию текущего C++."
                        )
                        return
                    if backup_note:
                        done_message += f" Прежний код: {backup_note}."
                    self.cpp_editor.setPlainText(c_code)
                    self._show_cpp_tab()
                    if self.current_project_dir:
                        try:
                            self.pm.save_reconstructed_cpp(c_code)
                        except (OSError, RuntimeError) as exc:
                            done_message += f" Не удалось сохранить reconstructed.cpp: {exc}"
                    self._request_pin_list(note=done_message, save=True)
                self._auto_commit("AI C++ reconstruction")
                self.statusBar().showMessage(done_message)
            else:
                err = str(res.get("error", "Ошибка AI-реконструкции."))
                self.statusBar().showMessage(f"Ошибка AI: {err}")
                QMessageBox.warning(self, "Ошибка AI-реконструкции", err)

        elif w_type == "static_analyze":
            report = res.get("report")
            db_dict = res.get("db_dict")
            if isinstance(db_dict, dict):
                self.analysis_db = AnalysisDB.from_dict(db_dict)
                self._persist_analysis_db()
            if not self.chk_overlay.isChecked():
                self.chk_overlay.blockSignals(True)
                self.chk_overlay.setChecked(True)
                self.chk_overlay.blockSignals(False)
                self._raw_asm_cache = self.asm_editor.toPlainText()
                self._overlay_enabled = True
                self.asm_editor.setReadOnly(True)
                self.cmb_verbosity.setEnabled(True)
                self.chk_substitute.setEnabled(True)
                self.chk_hide_auto.setEnabled(True)
            self._refresh_analysis_views()
            if report is not None:
                self.ai_dock.set_notes(report.format_summary())
                self.ai_dock.tabs.setCurrentIndex(0)
                if report.cancelled:
                    self.statusBar().showMessage("Статический автоанализ отменён пользователем.")
                else:
                    extras = []
                    if report.signatures_matched:
                        extras.append(f"сиг={report.signatures_matched}")
                    if report.prototypes_inferred:
                        extras.append(f"прото={report.prototypes_inferred}")
                    if report.switches_found:
                        extras.append(f"switch={report.switches_found}")
                    if report.structs_found:
                        extras.append(f"struct={report.structs_found}")
                    if report.progmem_tables_found:
                        extras.append(f"PROGMEM={report.progmem_tables_found}")
                    extra_s = f", {', '.join(extras)}" if extras else ""
                    self.statusBar().showMessage(
                        f"Автоанализ завершён за {report.elapsed_s:.2f} с: "
                        f"SFR={report.sfr_hits}, ф-ций={report.functions_renamed}"
                        f"{extra_s}, Xrefs={report.xrefs_total}, находок={report.findings_added}."
                    )
                    self._auto_commit("Static auto-analysis [auto]")

        elif w_type == "check_syntax":
            if res.get("success"):
                warns = [d for d in (res.get("diagnostics") or []) if d.get("severity") == "warning"]
                extra = f" (предупреждений: {len(warns)})" if warns else ""
                self.statusBar().showMessage(f"✓ Синтаксис C++ корректен{extra}.")
                if warns:
                    msg = "\n".join(f"Строка {d['line']}: {d['message']}" for d in warns[:20])
                    QMessageBox.information(self, "Проверка синтаксиса OK", f"Ошибок нет.{extra}\n\n{msg}")
            else:
                diags = res.get("diagnostics") or []
                first_err = next((d for d in diags if d.get("severity") == "error" and d.get("line", 0) > 0), None)
                if first_err:
                    self._show_cpp_tab()
                    self.cpp_editor.goto_line(int(first_err["line"]))
                err_txt = str(res.get("error") or "Ошибки синтаксиса")
                self.statusBar().showMessage("✗ Найдены ошибки синтаксиса C++.")
                QMessageBox.warning(self, "Ошибки синтаксиса C++", err_txt[:3000])

        elif w_type == "pin_usage":
            self._apply_pin_list(res, note=str(data.get("note") or ""), save=bool(data.get("save")))

        elif w_type == "rizin_import":
            if res.get("success"):
                rep = apply_rizin_analysis(self.analysis_db, res, layer="imported")
                self._refresh_analysis_views()
                self._persist_analysis_db()
                if data.get("include_decompile"):
                    bundle = build_decompiled_bundle(res, db=self.analysis_db)
                    if bundle.strip():
                        existing = self.cpp_editor.toPlainText()
                        if not existing.strip():
                            self.cpp_editor.setPlainText(bundle)
                        else:
                            self.cpp_editor.setPlainText(existing.rstrip() + "\n\n" + bundle)
                        self._refresh_cpp_outline()
                        self._show_cpp_tab()
                self.statusBar().showMessage(
                    f"Rizin импортирован: ф-ций {rep.functions_registered}, имён {rep.functions_renamed}, "
                    f"переменных {rep.vars_added}, xrefs {rep.xrefs_added}."
                )
                QMessageBox.information(self, "Импорт анализа Rizin", rep.format_summary())
            else:
                QMessageBox.warning(self, "Rizin", str(res.get("error") or "Ошибка анализа Rizin."))

        elif w_type == "rizin_decompile":
            if res.get("success"):
                code = str(res.get("code") or "").strip()
                if code:
                    header = f"\n// === Декомпиляция Rizin + rz-ghidra @ {res.get('address_hex')} ===\n"
                    existing = self.cpp_editor.toPlainText()
                    self.cpp_editor.setPlainText((existing.rstrip() + "\n" + header + code + "\n") if existing.strip() else (header + code + "\n"))
                    self._refresh_cpp_outline()
                    self._show_cpp_tab()
                    self.statusBar().showMessage(f"Декомпиляция {res.get('address_hex')} добавлена в редактор C++.")
                else:
                    QMessageBox.information(self, "Декомпиляция", "rz-ghidra вернул пустой результат.")
            else:
                QMessageBox.warning(self, "Rizin / rz-ghidra", str(res.get("error") or "Ошибка декомпиляции."))

        elif w_type == "simulide_inventory":
            report = res["inventory"]
            pins = report["mcu_pins"]
            summary = (
                "Схема: " + report["path"] + "\n"
                + "Версия/параметры симуляции: "
                + json.dumps(report["circuit"], ensure_ascii=False) + "\n"
                + "Компоненты: " + json.dumps(report["component_counts"], ensure_ascii=False) + "\n"
                + "MCU и конфигурация: " + json.dumps(report["mcus"], ensure_ascii=False, indent=2)
                + "\nПодключённые контакты MCU (только явные соединения):\n"
                + json.dumps(pins, ensure_ascii=False, indent=2)
                + "\nПодсказки по наблюдению (по соединениям схемы):\n"
                + json.dumps(report["observation_hints"], ensure_ascii=False, indent=2)
                + "\n\nЭто инвентаризация файла, не значения сигналов во время симуляции."
                + ("\nПолный отчёт: " + res["report_path"] if res["report_path"] else ""))
            QInputDialog.getMultiLineText(self, "Конфигурация схемы SimulIDE", "Данные из файла схемы:",
                                         summary[:30000])

        elif w_type == "simulide_compare":
            runs = res.get("runs", [])
            self.statusBar().showMessage("Схемы SimulIDE подготовлены; сравнение вручную.")
            QMessageBox.information(
                self, "SimulIDE: сравнение вручную",
                "Созданы копии одной схемы с разными HEX:\n" +
                "\n".join(f"{r['circuit']}  →  {r['firmware']}" for r in runs) +
                "\n\nСравнение содержимого Flash (не поведения): "
                + json.dumps(res.get("flash_equal", {}), ensure_ascii=False)
                + f"\nПротокол подготовки: {res['manifest']}"
                + "\n\nОткройте каждую схему в SimulIDE, нажмите Play, сравните нужные контакты "
                "при одинаковой частоте, EEPROM, входах и времени симуляции. "
                "SR2 не предоставляет интерфейс удалённого чтения I/O: совпадение не подтверждено."
                + ("\n\n" + res["clock_warning"] if res.get("clock_warning") else "")
                + "".join("\n" + w for r in runs for w in r.get("warnings", [])))

        elif w_type == "simulide_auto_verify":
            report = res["report"]
            terminal_evidence = (f"\nРасписание после наблюдаемого маркера: {res['scenario_path']}"
                                 f"\nBaseline и граница ввода (не общая готовность): {res['readiness_path']}"
                                 f"\nПовторная проверка маркера и RXEN0 в финальном прогоне: "
                                 f"{res['final_startup_path']}"
                                 if res.get('terminal_draft') else '')
            if report.get('serial_timing'):
                timing = report['serial_timing']
                terminal_evidence += (f"\nUART TX: {timing['outside_tolerance_count']} байт вне допуска; "
                                      f"максимальная разница {timing['max_delta_ps']} пс "
                                      f"(допуск {timing['tolerance_ps']} пс)"
                                      if timing['matched'] is not None else
                                      "\nUART TX: байты различаются, времена по индексам не сопоставляются")
            post_input = report.get('serial_post_boundary_timing')
            if post_input:
                terminal_evidence += (f"\nПосле первого ввода: {post_input['outside_tolerance_count']} из "
                                      f"{post_input['compared_bytes']} пар вне допуска "
                                      f"(доп. диагностика, полный UART уже оценён)"
                                      if post_input['available'] else
                                      "\nПосле первого ввода нет сопоставимых UART TX-байтов")
            if report["mismatch_count"]:
                title = f"SimulIDE I/O: различия ({report['mismatch_count']})"
                QMessageBox.warning(self, title,
                    json.dumps(report["mismatches"][:12], ensure_ascii=False, indent=2)
                    + f"\n\nОтчёт: {res['report_path']}" + terminal_evidence)
            elif report["inconclusive"]:
                title = "SimulIDE I/O: неопределённо"
                QMessageBox.warning(self, title, "Недостаточно наблюдений/есть неопределённые каналы.\n"
                                    + f"Отчёт: {res['report_path']}" + terminal_evidence)
            else:
                title = "SimulIDE I/O: выбранные наблюдения совпали"
                observations = ("выбранные цифровые каналы и UART-ответы"
                                if "serial_matched" in report else "выбранные цифровые каналы")
                QMessageBox.information(self, title,
                    f"Два изолированных запуска выполнили один сценарий; совпали {observations}. "
                    "Это не доказательство полной эквивалентности.\n"
                    + f"Отчёт: {res['report_path']}" + terminal_evidence)
            self.statusBar().showMessage(title)

        elif w_type == "simulide_vcd_compare":
            report = res["report"]
            mismatches = report["mismatches"]
            compared = len(report["signal_map"])
            if mismatches:
                title = "VCD: различия в наблюдаемых каналах"
                details = json.dumps(mismatches[:12], ensure_ascii=False, indent=2)
                if len(mismatches) > 12:
                    details += f"\n…ещё {len(mismatches) - 12} различий в отчёте."
                QMessageBox.warning(self, title, details + f"\n\nОтчёт: {res['path']}")
            elif report["inconclusive"]:
                title = "VCD: недостаточно данных"
                QMessageBox.warning(
                    self, title,
                    f"Сопоставлено каналов: {compared}. Нет общих/активных каналов, "
                    "либо есть неопределённые уровни/несопоставленные каналы.\n"
                    f"Отчёт: {res['path']}")
            else:
                title = "VCD: наблюдаемые фронты совпали"
                QMessageBox.information(
                    self, title, f"Сопоставлено каналов: {compared}. "
                    "Временные ряды совпали в выбранном допуске, но это не доказательство "
                    f"эквивалентности прошивок.\nОтчёт: {res['path']}")
            self.statusBar().showMessage(title)

        elif w_type == "simulide_traces":
            report = res["report"]
            mismatches = report["mismatches"]
            if mismatches:
                title = "Трассы различаются"
                details = json.dumps(mismatches[:12], ensure_ascii=False, indent=2)
                if len(mismatches) > 12:
                    details += f"\n…ещё {len(mismatches) - 12} расхождений в отчёте."
                QMessageBox.warning(self, title, details + f"\n\nОтчёт: {res['path']}")
            elif report["inconclusive"]:
                title = "Трассы: недостаточно данных"
                QMessageBox.warning(self, title, "Нет переходов уровня; сравнение неопределённо.\n"
                                    f"Отчёт: {res['path']}")
            else:
                title = "Наблюдаемые переходы совпали"
                QMessageBox.information(self, title,
                    "Совпали только фронты одного сигнала в выбранном окне. "
                    "Происхождение CSV и момент сброса не проверены; это не доказательство "
                    f"эквивалентности прошивок.\nОтчёт: {res['path']}")
            self.statusBar().showMessage(title)

        elif w_type == "simulide_run":
            run = res["runs"][0]
            self.statusBar().showMessage("Схема передана SimulIDE; запуск симуляции не подтверждён.")
            QMessageBox.information(
                self, "SimulIDE",
                f"Схема: {run['circuit']}\nHEX: {run['firmware']}\nMCU: {run['circ_id']}"
                f"\nЧастота схемы: {run['frequency'] or 'не указана'}"
                "\n\nПроверьте загрузку прошивки в SimulIDE и нажмите Play. "
                "Это не проверка поведения или эквивалентности."
                + f"\nПротокол подготовки: {res['manifest']}"
                + ("\n\n" + res["clock_warning"] if res.get("clock_warning") else "")
                + "".join("\n" + w for w in run.get("warnings", [])))

        elif w_type == "verify_io":
            is_match = bool(res.get("is_io_match", False))
            match_pct = float(res.get("match_percent", 0.0))
            is_mock = bool(res.get("is_mock", False))
            inconclusive = bool(res.get("inconclusive", False))
            reason = str(res.get("reason", ""))

            self.ai_dock.set_v2_status(
                is_match,
                match_pct,
                is_mock=is_mock,
                inconclusive=inconclusive,
                reason=reason,
            )
            try:
                self.pm.update_verification_status(io_behavioral=is_match)
            except Exception:
                pass

            if is_mock:
                self.statusBar().showMessage(tr("msg_v2_unavailable"))
                QMessageBox.warning(self, "Эмулятор недоступен", reason or tr("msg_v2_unavailable"))
            elif is_match:
                self.statusBar().showMessage(tr("msg_v2_ok"))
            else:
                self.statusBar().showMessage(
                    f"I/O Верификация: {match_pct:.1f}% ({reason or 'есть расхождения'})."
                )

    def _on_worker_error(self, err_msg: str):
        self.statusBar().showMessage(f"Ошибка: {err_msg}")
        QMessageBox.critical(self, "Ошибка исполнения", err_msg)
