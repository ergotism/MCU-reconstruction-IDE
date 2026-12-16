"""
Локальный Git-трекер для артефактов проекта прошивки (ASM, C/C++, analysis_db.json, project.json).

ВАЖНО:
- Создаёт изолированный репозиторий строго ВНУТРИ папки проекта (`<project>/.git`),
  не затрагивая внешний git-репозиторий самой IDE (проверяется наличие `<project>/.git`).
- Каталог `backup/` (оригинал прошивки) и бинарные файлы (`*.hex`, `*.bin`, `*.elf`, `*.o`)
  исключены через `.gitignore` и запрещены для `commit()` / `restore_file()`.
- Все команды запускаются списком аргументов с таймаутом и без запуска системной оболочки.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

_GIT_TIMEOUT_SEC = 20
_SAFE_REV_RE = re.compile(r"^(?:[0-9a-fA-F]{4,40}|HEAD(?:~\d+|\^\d*)?)$")

PROJECT_GITIGNORE = """\
# Оригинал прошивки и бинарные артефакты сборки не хранятся в Git
backup/
*.hex
*.ihex
*.ihx
*.bin
*.elf
*.o
*.tmp
*.log
__pycache__/
"""


def _win_creation_flags() -> int:
    return 0x08000000 if sys.platform == "win32" else 0


@dataclass(frozen=True)
class GitCommitInfo:
    hash: str
    short_hash: str
    date: str
    message: str


class ProjectGitTracker:
    """Обёртка над локальным Git-репозиторием внутри одного проекта прошивки."""

    def __init__(self, project_dir: Union[str, Path], git_binary: Optional[str] = None):
        self.project_dir = Path(project_dir).resolve()
        self.git_binary = git_binary or shutil.which("git")

    @classmethod
    def is_git_installed(cls) -> bool:
        return shutil.which("git") is not None

    def is_available(self) -> bool:
        return bool(self.git_binary)

    def is_initialized(self) -> bool:
        return (self.project_dir / ".git").exists()

    def _validate_rel_path(self, rel_path: str) -> str:
        raw = str(rel_path or "").strip().replace("\\", "/")
        if not raw or raw.startswith("/") or raw.startswith("-"):
            raise ValueError(f"Недопустимый относительный путь: {rel_path!r}")
        resolved = (self.project_dir / raw).resolve()
        try:
            rel = resolved.relative_to(self.project_dir)
        except ValueError as exc:
            raise ValueError(f"Путь выходит за пределы проекта: {rel_path!r}") from exc
        if rel.parts and rel.parts[0] == "backup":
            raise PermissionError("Операции Git над каталогом backup/ запрещены (защищённый оригинал).")
        if rel.parts and rel.parts[0] == ".git":
            raise PermissionError("Операции над служебным каталогом .git/ запрещены.")
        return rel.as_posix()

    @staticmethod
    def _validate_rev(rev: str) -> str:
        clean = str(rev or "").strip()
        if not _SAFE_REV_RE.match(clean):
            raise ValueError(f"Недопустимый идентификатор коммита: {rev!r}")
        return clean

    def _run(self, args: Sequence[str], *, require_init: bool = True) -> subprocess.CompletedProcess[str]:
        if not self.git_binary:
            raise RuntimeError("Утилита git не найдена в PATH. Установите Git для версионирования кода.")
        if not self.project_dir.is_dir():
            raise FileNotFoundError(f"Каталог проекта не найден: {self.project_dir}")
        if require_init and not self.is_initialized():
            raise RuntimeError("Git ещё не инициализирован в этом проекте.")

        cmd = [self.git_binary, "-C", str(self.project_dir), *args]
        try:
            return subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=_win_creation_flags(),
                timeout=_GIT_TIMEOUT_SEC,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"Команда git превысила таймаут ({_GIT_TIMEOUT_SEC} с).") from exc

    def _ensure_local_identity(self) -> None:
        for key, default in (("user.name", "MCU IDE User"), ("user.email", "mcu-ide@local")):
            chk = self._run(["config", "--get", key])
            if chk.returncode != 0 or not chk.stdout.strip():
                self._run(["config", "--local", key, default])

    def init_repo(self, initial_commit: bool = True) -> Dict[str, Any]:
        """Инициализирует локальный Git-репозиторий проекта и пишет .gitignore."""
        if not self.is_available():
            return {"success": False, "error": "git не найден в PATH."}
        self.project_dir.mkdir(parents=True, exist_ok=True)

        already = self.is_initialized()
        if not already:
            proc = self._run(["init", "-q"], require_init=False)
            if proc.returncode != 0:
                return {"success": False, "error": proc.stderr.strip() or "Ошибка git init."}

        gi_path = self.project_dir / ".gitignore"
        if not gi_path.exists():
            gi_path.write_text(PROJECT_GITIGNORE, encoding="utf-8")

        self._ensure_local_identity()

        commit_res = None
        if initial_commit and not already:
            commit_res = self.commit("Initial project snapshot")

        return {
            "success": True,
            "already_initialized": already,
            "initial_commit": commit_res,
        }

    def status(self) -> Dict[str, Any]:
        """Возвращает текущие незафиксированные изменения в проекте."""
        if not self.is_available():
            return {"available": False, "initialized": False, "entries": []}
        if not self.is_initialized():
            return {"available": True, "initialized": False, "entries": []}

        proc = self._run(["status", "--porcelain", "-uall"])
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip())

        entries: List[Dict[str, str]] = []
        for line in proc.stdout.splitlines():
            if len(line) < 4:
                continue
            code = line[:2].strip() or "M"
            path = line[3:].strip().strip('"')
            if path.startswith("backup/"):
                continue
            entries.append({"status": code, "path": path})
        return {
            "available": True,
            "initialized": True,
            "entries": entries,
            "is_dirty": bool(entries),
        }

    def commit(self, message: str, paths: Optional[Sequence[str]] = None) -> Dict[str, Any]:
        """Сохраняет снимок текстовых артефактов проекта (ASM, C/C++, analysis_db.json)."""
        clean_msg = " ".join(str(message or "").strip().splitlines())[:200]
        if not clean_msg:
            return {"success": False, "committed": False, "error": "Сообщение коммита не может быть пустым."}
        if not self.is_available() or not self.is_initialized():
            return {"success": False, "committed": False, "error": "Git не инициализирован в проекте."}

        self._ensure_local_identity()

        if paths:
            safe_paths = [self._validate_rel_path(p) for p in paths]
            add_proc = self._run(["add", "-A", "--", *safe_paths])
        else:
            add_proc = self._run(["add", "-A", "--", "."])
            # Дополнительная страховка: исключить backup/ из индекса, если кто-то добавил вручную
            self._run(["reset", "-q", "--", "backup"])

        if add_proc.returncode != 0:
            return {"success": False, "committed": False, "error": add_proc.stderr.strip()}

        diff_cached = self._run(["diff", "--cached", "--quiet"])
        if diff_cached.returncode == 0:
            return {"success": True, "committed": False, "reason": "Нет изменений для коммита."}

        c_proc = self._run(["commit", "-m", clean_msg])
        if c_proc.returncode != 0:
            return {"success": False, "committed": False, "error": c_proc.stderr.strip() or c_proc.stdout.strip()}

        rev = self._run(["rev-parse", "--short", "HEAD"])
        return {
            "success": True,
            "committed": True,
            "short_hash": rev.stdout.strip(),
            "message": clean_msg,
        }

    def log(self, limit: int = 50, path: Optional[str] = None) -> List[GitCommitInfo]:
        if not self.is_available() or not self.is_initialized():
            return []
        args = ["log", f"-n{max(1, min(500, int(limit)))}", "--date=format:%Y-%m-%d %H:%M", "--format=%H%x1f%h%x1f%ad%x1f%s"]
        if path:
            args.extend(["--", self._validate_rel_path(path)])
        proc = self._run(args)
        if proc.returncode != 0:
            return []
        items: List[GitCommitInfo] = []
        for line in proc.stdout.splitlines():
            parts = line.split("\x1f")
            if len(parts) == 4:
                items.append(GitCommitInfo(hash=parts[0], short_hash=parts[1], date=parts[2], message=parts[3]))
        return items

    def diff(
        self,
        *,
        rev_a: Optional[str] = None,
        rev_b: Optional[str] = None,
        path: Optional[str] = None,
    ) -> str:
        """Возвращает unified diff (рабочее дерево vs HEAD, или rev_a..rev_b)."""
        if not self.is_available() or not self.is_initialized():
            return ""
        args = ["diff", "--no-color"]
        if rev_a and rev_b:
            args.append(f"{self._validate_rev(rev_a)}..{self._validate_rev(rev_b)}")
        elif rev_a:
            args.append(self._validate_rev(rev_a))
        else:
            # Сравниваем с HEAD (если коммиты уже есть), иначе — с пустым индексом
            has_head = self._run(["rev-parse", "--verify", "HEAD"]).returncode == 0
            if has_head:
                args.append("HEAD")
        if path:
            args.extend(["--", self._validate_rel_path(path)])
        proc = self._run(args)
        if proc.returncode != 0:
            return proc.stderr.strip()
        return proc.stdout

    def show_commit_diff(self, commit_hash: str, path: Optional[str] = None) -> str:
        if not self.is_available() or not self.is_initialized():
            return ""
        rev = self._validate_rev(commit_hash)
        args = ["show", "--no-color", "--format=commit %h (%ad)%n%s%n", "--date=format:%Y-%m-%d %H:%M", "--patch", rev]
        if path:
            args.extend(["--", self._validate_rel_path(path)])
        proc = self._run(args)
        if proc.returncode != 0:
            return proc.stderr.strip()
        return proc.stdout

    def list_commit_files(self, commit_hash: str) -> List[str]:
        if not self.is_available() or not self.is_initialized():
            return []
        rev = self._validate_rev(commit_hash)
        proc = self._run(["diff-tree", "--no-commit-id", "--name-only", "-r", "--root", rev])
        if proc.returncode != 0:
            return []
        return [
            ln.strip()
            for ln in proc.stdout.splitlines()
            if ln.strip() and not ln.strip().startswith("backup/") and ln.strip() != ".gitignore"
        ]

    def restore_file(self, commit_hash: str, rel_path: str) -> Path:
        """Восстанавливает один файл проекта из указанного коммита (кроме backup/)."""
        rev = self._validate_rev(commit_hash)
        safe_rel = self._validate_rel_path(rel_path)
        proc = self._run(["checkout", rev, "--", safe_rel])
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or f"Не удалось восстановить {safe_rel} из {rev}.")
        return self.project_dir / safe_rel
