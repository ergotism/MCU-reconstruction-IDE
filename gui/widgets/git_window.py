# gui/widgets/git_window.py
"""
Отдельное немодальное окно Git проекта и встроенный безопасный Git-терминал.

Git доступен независимо от режима AI (как в offline, так и с ИИ).
Встроенный терминал запускает строго исполняемый файл `git` через `subprocess`
без системной оболочки и блокирует команды, способные повредить `backup/`
(Read-Only оригинал прошивки).
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QFont, QKeyEvent
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from core.git_tracker import ProjectGitTracker
from gui.widgets.git_widget import GitWidget

_GIT_CMD_TIMEOUT_SEC = 30
_BLOCKED_BACKUP_SUBCMDS = frozenset({"add", "rm", "mv", "checkout", "restore", "reset", "clean"})
_SHORT_GIT_SUBCMDS = frozenset({
    "status", "log", "diff", "show", "branch", "tag", "add", "commit",
    "restore", "checkout", "stash", "reflog", "blame", "shortlog",
    "rev-parse", "describe", "config", "remote", "fetch", "pull", "push",
    "merge", "rebase", "cherry-pick", "ls-files", "check-ignore", "init",
    "reset", "mv", "switch", "grep", "help",
})
_BLOCKED_GLOBAL_FLAGS = ("--git-dir", "--work-tree", "--exec-path", "--upload-pack", "--receive-pack")
# Глобальные опции, допустимые перед подкомандой. Остальные (в частности `-c` и
# `--config-env`, задающие alias с `!shell`) меняют смысл команды и запрещены.
_SAFE_LEADING_FLAGS = frozenset({
    "--no-pager", "-p", "-P", "--paginate", "--no-optional-locks",
    "--literal-pathspecs", "--version", "-v", "--help", "-h",
})


def _win_creation_flags() -> int:
    return 0x08000000 if sys.platform == "win32" else 0


def parse_and_validate_git_command(raw_command: str) -> Tuple[Optional[List[str]], Optional[str]]:
    """
    Разбирает введённую пользователем строку в список аргументов для `git`.
    Принимает как `git status`, так и сокращённое `status`.
    Возвращает `(args, None)` или `(None, error_message)`.
    """
    text = (raw_command or "").strip()
    if not text:
        return None, "Пустая команда."
    # Блокируем метасимволы оболочки (на случай попытки ввести `status && ...`)
    for bad in ("&&", "||", ";", "|", "`", "$("):
        if bad in text:
            return None, f"Оператор {bad!r} не поддерживается во встроенном Git-терминале. Вводите одну команду git."
    try:
        tokens = shlex.split(text, posix=(os.name != "nt"))
    except ValueError as exc:
        return None, f"Ошибка разбора аргументов: {exc}"
    if not tokens:
        return None, "Пустая команда."

    # На Windows shlex(posix=False) оставляет внешние кавычки — аккуратно снимаем
    cleaned = [t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in ('"', "'") else t for t in tokens]
    first_low = cleaned[0].lower()
    had_git_prefix = first_low in ("git", "git.exe")
    if had_git_prefix:
        args = cleaned[1:]
    else:
        if first_low not in _SHORT_GIT_SUBCMDS:
            return (
                None,
                f"Команда {cleaned[0]!r} не поддерживается: встроенный терминал выполняет только команды git "
                "(например: `git status`, `log --oneline`, `diff`). Для прочих команд используйте системный терминал.",
            )
        args = cleaned

    if not args:
        return None, "Укажите подкоманду git (например: status, log --oneline -20, diff)."

    subcmd = ""
    for a in args:
        if a == "-C" or any(a.lower().startswith(fl) for fl in _BLOCKED_GLOBAL_FLAGS):
            return None, f"Флаг {a!r} заблокирован: встроенный Git-терминал ограничен каталогом текущего проекта."
        if not subcmd:
            if not a.startswith("-"):
                subcmd = a.lower()
            elif a not in _SAFE_LEADING_FLAGS:
                return None, f"Глобальный флаг {a!r} перед подкомандой заблокирован."

    # Защита backup/ (Read-Only оригинал прошивки), обхода каталога и разрушительного git clean -x
    if subcmd == "clean" and any(a.startswith("-") and "x" in a.lower() for a in args):
        return (
            None,
            "Команда `git clean -x` заблокирована во встроенном терминале, так как может удалить "
            "игнорируемый каталог `backup/` с оригинальной прошивкой.",
        )
    if subcmd in _BLOCKED_BACKUP_SUBCMDS:
        for a in args[1:] if args and args[0].lower() == subcmd else args:
            if a.startswith("-"):
                continue
            raw_norm = a.replace("\\", "/")
            if raw_norm.startswith("/") or (len(raw_norm) >= 2 and raw_norm[1] == ":") or ".." in raw_norm.split("/"):
                return None, f"Путь {a!r} выходит за пределы каталога проекта и заблокирован."
            norm = raw_norm.lstrip("./").lower()
            if norm == "backup" or norm.startswith("backup/"):
                return (
                    None,
                    f"Операция `{subcmd}` над каталогом `backup/` заблокирована для защиты "
                    "оригинальной прошивки (Read-Only).",
                )
    if subcmd == "stash" and any(a == "--all" or (re.fullmatch(r"-[a-z]*a[a-z]*", a) is not None) for a in args):
        return None, "`git stash --all` уберёт из рабочего каталога игнорируемый `backup/` и заблокирован."
    if subcmd == "add" and any(a in ("-f", "--force") for a in args):
        return None, "Флаг `git add --force` заблокирован (защита игнорируемого каталога `backup/`)."

    return args, None


def launch_external_terminal(project_dir: Path) -> Tuple[bool, str]:
    """Открывает внешний системный терминал (Windows Terminal / PowerShell / CMD / Linux) в папке проекта."""
    cwd = Path(project_dir).resolve()
    if not cwd.is_dir():
        return False, f"Каталог проекта не найден: {cwd}"
    try:
        if sys.platform == "win32":
            wt = shutil.which("wt")
            if wt:
                subprocess.Popen([wt, "-d", str(cwd)])
                return True, "Windows Terminal"
            pwsh = shutil.which("pwsh") or shutil.which("powershell")
            if pwsh:
                subprocess.Popen(
                    [pwsh, "-NoExit", "-Command", f"Set-Location -LiteralPath '{str(cwd).replace(chr(39), chr(39)*2)}'"],
                    cwd=str(cwd),
                    creationflags=0x00000010,  # CREATE_NEW_CONSOLE
                )
                return True, "PowerShell"
            cmd_exe = shutil.which("cmd") or os.environ.get("COMSPEC", "cmd.exe")
            subprocess.Popen([cmd_exe], cwd=str(cwd), creationflags=0x00000010)
            return True, "CMD"
        if sys.platform == "darwin":
            subprocess.Popen(["open", "-a", "Terminal", str(cwd)])
            return True, "Terminal.app"
        for term, argv in (
            ("x-terminal-emulator", ["x-terminal-emulator"]),
            ("gnome-terminal", ["gnome-terminal", f"--working-directory={cwd}"]),
            ("konsole", ["konsole", "--workdir", str(cwd)]),
            ("xfce4-terminal", ["xfce4-terminal", f"--working-directory={cwd}"]),
            ("xterm", ["xterm"]),
        ):
            exe = shutil.which(term)
            if exe:
                subprocess.Popen([exe, *argv[1:]], cwd=str(cwd))
                return True, term
        return False, "Не найден системный эмулятор терминала (используйте встроенный Git-терминал)."
    except OSError as exc:
        return False, str(exc)


class _GitCmdWorker(QThread):
    finished_cmd = Signal(int, str, str)  # returncode, stdout, stderr

    def __init__(self, git_exe: str, args: List[str], cwd: Path, parent=None):
        super().__init__(parent)
        self.git_exe = git_exe
        self.args = args
        self.cwd = cwd

    def run(self) -> None:
        try:
            proc = subprocess.run(
                [self.git_exe, *self.args],
                cwd=str(self.cwd),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                creationflags=_win_creation_flags(),
                timeout=_GIT_CMD_TIMEOUT_SEC,
            )
            self.finished_cmd.emit(proc.returncode, proc.stdout or "", proc.stderr or "")
        except subprocess.TimeoutExpired:
            self.finished_cmd.emit(124, "", f"Команда превысила таймаут ({_GIT_CMD_TIMEOUT_SEC} с).")
        except OSError as exc:
            self.finished_cmd.emit(127, "", str(exc))


class _HistoryLineEdit(QLineEdit):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._history: List[str] = []
        self._pos = 0

    def push(self, cmd: str) -> None:
        if cmd and (not self._history or self._history[-1] != cmd):
            self._history.append(cmd)
        self._pos = len(self._history)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_Up and self._history:
            self._pos = max(0, self._pos - 1)
            self.setText(self._history[self._pos])
            return
        if event.key() == Qt.Key.Key_Down and self._history:
            self._pos = min(len(self._history), self._pos + 1)
            self.setText(self._history[self._pos] if self._pos < len(self._history) else "")
            return
        super().keyPressEvent(event)


class GitTerminalDialog(QDialog):
    """Встроенный безопасный терминал Git для текущего каталога проекта."""

    command_completed = Signal()

    def __init__(self, project_dir: Optional[Path] = None, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle("Терминал Git")
        self.setWindowFlag(Qt.WindowType.Window, True)
        self.resize(780, 440)
        self._project_dir: Optional[Path] = Path(project_dir) if project_dir else None
        self._worker: Optional[_GitCmdWorker] = None

        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(6)

        hdr = QHBoxLayout()
        self.lbl_cwd = QLabel()
        self.lbl_cwd.setStyleSheet("font-size: 11px;")
        hdr.addWidget(self.lbl_cwd, stretch=1)

        btn_ext = QPushButton("Открыть внешний терминал")
        btn_ext.setToolTip("Запустить системный PowerShell / CMD / Terminal в папке проекта")
        btn_ext.clicked.connect(self._open_external)
        hdr.addWidget(btn_ext)

        btn_clear = QPushButton("Очистить")
        btn_clear.clicked.connect(self._clear_output)
        hdr.addWidget(btn_clear)
        lay.addLayout(hdr)

        quick = QHBoxLayout()
        for label, cmd in (
            ("status", "git status"),
            ("log", "git log --oneline -20"),
            ("diff --stat", "git diff --stat"),
            ("branch", "git branch -a"),
        ):
            b = QPushButton(label)
            b.setStyleSheet("padding: 2px 8px; font-size: 11px;")
            b.clicked.connect(lambda _=False, c=cmd: self.run_command(c))
            quick.addWidget(b)
        quick.addStretch()
        lay.addLayout(quick)

        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        mono = QFont("Consolas" if sys.platform == "win32" else "Monospace", 9)
        mono.setStyleHint(QFont.StyleHint.Monospace)
        self.output.setFont(mono)
        lay.addWidget(self.output, stretch=1)

        inp_row = QHBoxLayout()
        inp_row.addWidget(QLabel("git>"))
        self.cmd_input = _HistoryLineEdit()
        self.cmd_input.setPlaceholderText("Введите команду git (напр. status, log -n 5, diff)...")
        self.cmd_input.returnPressed.connect(self._on_submit)
        inp_row.addWidget(self.cmd_input, stretch=1)

        self.btn_run = QPushButton("Выполнить")
        self.btn_run.clicked.connect(self._on_submit)
        inp_row.addWidget(self.btn_run)
        lay.addLayout(inp_row)

        self.set_project_dir(self._project_dir)

    def set_project_dir(self, project_dir: Optional[Path]) -> None:
        self._project_dir = Path(project_dir) if project_dir else None
        if self._project_dir and self._project_dir.is_dir():
            self.lbl_cwd.setText(f"Каталог: {self._project_dir.resolve()}")
            self.cmd_input.setEnabled(True)
            self.btn_run.setEnabled(True)
        else:
            self.lbl_cwd.setText("Проект не открыт (откройте или создайте проект).")
            self.cmd_input.setEnabled(False)
            self.btn_run.setEnabled(False)

    def _clear_output(self) -> None:
        self.output.clear()

    def _open_external(self) -> None:
        if not self._project_dir or not self._project_dir.is_dir():
            QMessageBox.warning(self, "Терминал Git", "Сначала откройте проект.")
            return
        ok, msg = launch_external_terminal(self._project_dir)
        if not ok:
            QMessageBox.information(self, "Внешний терминал", msg)
        else:
            self.output.appendPlainText(f"[info] Открыт внешний терминал ({msg}) в {self._project_dir}\n")

    def _on_submit(self) -> None:
        cmd = self.cmd_input.text().strip()
        if not cmd:
            return
        self.cmd_input.push(cmd)
        self.cmd_input.clear()
        self.run_command(cmd)

    def run_command(self, raw_command: str) -> None:
        if not self._project_dir or not self._project_dir.is_dir():
            self.output.appendPlainText("[error] Проект не открыт.\n")
            return
        if self._worker is not None and self._worker.isRunning():
            self.output.appendPlainText("[warn] Дождитесь завершения предыдущей команды.\n")
            return
        args, err = parse_and_validate_git_command(raw_command)
        if err or args is None:
            self.output.appendPlainText(f"$ {raw_command}\n[blocked] {err}\n")
            return
        git_exe = shutil.which("git")
        if not git_exe:
            self.output.appendPlainText("[error] Git CLI не найден в PATH.\n")
            return

        self.output.appendPlainText(f"$ git {' '.join(args)}")
        self.btn_run.setEnabled(False)
        self.cmd_input.setEnabled(False)
        w = _GitCmdWorker(git_exe, args, self._project_dir, self)
        w.finished_cmd.connect(self._on_finished)
        w.finished.connect(self._cleanup)
        self._worker = w
        w.start()

    def _on_finished(self, rc: int, stdout: str, stderr: str) -> None:
        if stdout:
            self.output.appendPlainText(stdout.rstrip("\n"))
        if stderr:
            self.output.appendPlainText(stderr.rstrip("\n"))
        if rc != 0:
            self.output.appendPlainText(f"[exit {rc}]")
        self.output.appendPlainText("")
        self.command_completed.emit()

    def _cleanup(self) -> None:
        if self._worker is not None:
            self._worker.deleteLater()
            self._worker = None
        has_dir = bool(self._project_dir and self._project_dir.is_dir())
        self.btn_run.setEnabled(has_dir)
        self.cmd_input.setEnabled(has_dir)
        if has_dir:
            self.cmd_input.setFocus()


class GitWindow(QDialog):
    """Отдельное немодальное окно Git проекта с кнопкой вызова терминала."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle("Git проекта — MCU Reconstruction IDE")
        self.setWindowFlag(Qt.WindowType.Window, True)
        self.resize(820, 560)
        self._project_dir: Optional[Path] = None
        self.terminal_dialog: Optional[GitTerminalDialog] = None

        lay = QVBoxLayout(self)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.setSpacing(6)

        bar = QHBoxLayout()
        bar.setContentsMargins(4, 2, 4, 2)
        self.lbl_hint = QLabel("Версионирование ASM/C++ (каталог backup/ защищён от изменений)")
        self.lbl_hint.setStyleSheet("font-size: 11px;")
        self.lbl_hint.setWordWrap(True)
        self.lbl_hint.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        bar.addWidget(self.lbl_hint, stretch=1)

        self.btn_terminal = QPushButton("Терминал Git")
        self.btn_terminal.setToolTip("Открыть встроенный безопасный терминал Git для проекта")
        self.btn_terminal.clicked.connect(self.open_terminal)
        bar.addWidget(self.btn_terminal)

        self.btn_ext_terminal = QPushButton("Внешний терминал")
        self.btn_ext_terminal.setToolTip("Открыть системный PowerShell / CMD / Terminal в папке проекта")
        self.btn_ext_terminal.clicked.connect(self.open_external_terminal)
        bar.addWidget(self.btn_ext_terminal)
        lay.addLayout(bar)

        self.git_widget = GitWidget(self)
        lay.addWidget(self.git_widget, stretch=1)

    def set_tracker(self, tracker: Optional[ProjectGitTracker]) -> None:
        self._project_dir = tracker.project_dir if tracker is not None else None
        self.git_widget.set_tracker(tracker)
        if self.terminal_dialog is not None:
            self.terminal_dialog.set_project_dir(self._project_dir)

    def open_terminal(self) -> None:
        if self.terminal_dialog is None:
            self.terminal_dialog = GitTerminalDialog(self._project_dir, self)
            self.terminal_dialog.command_completed.connect(self.git_widget.refresh)
        else:
            self.terminal_dialog.set_project_dir(self._project_dir)
        self.terminal_dialog.show()
        self.terminal_dialog.raise_()
        self.terminal_dialog.activateWindow()

    def open_external_terminal(self) -> None:
        if not self._project_dir or not self._project_dir.is_dir():
            QMessageBox.warning(self, "Git", "Сначала откройте проект.")
            return
        ok, msg = launch_external_terminal(self._project_dir)
        if not ok:
            QMessageBox.information(self, "Внешний терминал", msg)
