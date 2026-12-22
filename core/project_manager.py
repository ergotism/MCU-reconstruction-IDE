# core/project_manager.py
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

# Запрещённые имена файлов в Windows
_WINDOWS_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})
_INVALID_NAME_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def validate_project_name(project_name: str) -> str:
    """Проверяет имя проекта на path traversal и недопустимые символы ОС."""
    if not isinstance(project_name, str):
        raise ValueError("Имя проекта должно быть строкой.")

    cleaned = project_name.strip()
    if not cleaned:
        raise ValueError("Имя проекта не может быть пустым.")
    if cleaned in (".", ".."):
        raise ValueError(f"Недопустимое имя проекта: {project_name!r}")
    if _INVALID_NAME_CHARS_RE.search(cleaned):
        raise ValueError(
            "Имя проекта содержит недопустимые символы (запрещены слэши, управляющие символы и <>:\"|?*)."
        )
    if cleaned.endswith((".", " ")):
        raise ValueError("Имя проекта не должно заканчиваться точкой или пробелом.")

    stem_upper = cleaned.split(".", 1)[0].upper()
    if stem_upper in _WINDOWS_RESERVED_NAMES:
        raise ValueError(f"Имя проекта '{cleaned}' зарезервировано операционной системой.")

    if len(cleaned) > 120:
        raise ValueError("Имя проекта слишком длинное (максимум 120 символов).")

    return cleaned


class ProjectManager:
    def __init__(self, workspace_dir: str | Path):
        self.workspace_dir = Path(workspace_dir).resolve()
        self.current_project_dir: Path | None = None
        self.backup_dir: Path | None = None
        self.asm_dir: Path | None = None
        self.src_dir: Path | None = None
        self.metadata_file: Path | None = None
        # Диагностика последней загрузки analysis_db.json (см. load_analysis_db).
        self.analysis_db_warning: str = ""
        self._analysis_db_locked: Path | None = None

    def _bind_project_dir(self, project_dir: Path) -> None:
        self.current_project_dir = project_dir
        self.backup_dir = project_dir / "backup"
        self.asm_dir = project_dir / "disasm"
        self.src_dir = project_dir / "reconstructed_src"
        self.metadata_file = project_dir / "project.json"

    def _ensure_within_workspace(self, candidate: Path) -> Path:
        base = self.workspace_dir.resolve()
        resolved = candidate.resolve()
        try:
            rel = resolved.relative_to(base)
        except ValueError as exc:
            raise ValueError(
                f"Путь проекта выходит за пределы рабочей директории: {base}"
            ) from exc
        if rel == Path("."):
            raise ValueError("Путь проекта не может совпадать с рабочей директорией.")
        return resolved

    def create_project(
        self,
        project_name: str,
        target_mcu: str = "atmega328p",
        overwrite: bool = False,
        *,
        board_id: str | None = None,
        f_cpu: int | None = None,
    ) -> Path:
        """Создаёт структуру нового проекта реверс-инжиниринга."""
        safe_name = validate_project_name(project_name)
        project_dir = self._ensure_within_workspace(self.workspace_dir / safe_name)
        meta_path = project_dir / "project.json"

        if meta_path.exists() and not overwrite:
            raise FileExistsError(
                f"Проект '{safe_name}' уже существует ({project_dir}). "
                "Откройте его или выберите другое имя."
            )

        self._bind_project_dir(project_dir)
        assert self.backup_dir and self.asm_dir and self.src_dir

        for directory in (self.backup_dir, self.asm_dir, self.src_dir):
            directory.mkdir(parents=True, exist_ok=True)

        metadata = {
            "project_name": safe_name,
            "target_mcu": target_mcu,
            "board_id": board_id,
            "f_cpu": int(f_cpu) if f_cpu is not None else None,
            "created_at": datetime.now().isoformat(),
            "original_firmware": None,
            "sha256": None,
            "eeprom_dump": None,
            "eeprom_sha256": None,
            "verification_status": {
                "asm_bit_exact": False,
                "io_behavioral": False,
            },
        }
        self._write_metadata(metadata)
        return project_dir

    def open_project(self, project_dir: str | Path) -> dict[str, Any]:
        """Открывает существующий проект по пути к его каталогу."""
        target = Path(project_dir).resolve()
        meta_path = target / "project.json"
        if not meta_path.is_file():
            raise FileNotFoundError(f"Файл проекта project.json не найден в: {target}")

        with open(meta_path, "r", encoding="utf-8") as f:
            metadata = json.load(f)
        if not isinstance(metadata, dict):
            raise ValueError(f"Повреждённый project.json в: {target}")

        self._bind_project_dir(target)
        assert self.backup_dir and self.asm_dir and self.src_dir
        for directory in (self.backup_dir, self.asm_dir, self.src_dir):
            directory.mkdir(parents=True, exist_ok=True)

        return metadata

    def save_original_firmware(self, source_file_path: str | Path) -> tuple[Path, str]:
        """
        Копирует исходную прошивку в /backup, считает SHA-256 (нижний регистр) и
        ставит на файл статус Read-Only на уровне операционной системы.
        """
        if not self.backup_dir or not self.backup_dir.exists() or not self.metadata_file:
            raise RuntimeError("Проект не инициализирован.")

        source_path = Path(source_file_path)
        if not source_path.is_file():
            raise FileNotFoundError(f"Исходный файл прошивки не найден: {source_path}")

        safe_filename = Path(source_path.name).name
        if not safe_filename or safe_filename in (".", ".."):
            raise ValueError(f"Некорректное имя файла прошивки: {source_path.name!r}")

        dest_file_path = (self.backup_dir / f"original_{safe_filename}").resolve()
        try:
            dest_file_path.relative_to(self.backup_dir.resolve())
        except ValueError as exc:
            raise ValueError("Недопустимый путь назначения в папке backup.") from exc

        metadata = self._read_metadata()
        existing_name = metadata.get("original_firmware")
        if dest_file_path.exists() or (existing_name and (self.backup_dir / existing_name).exists()):
            raise FileExistsError(
                "В этом проекте уже сохранён защищённый оригинал прошивки. "
                "Создайте новый проект для анализа другой прошивки."
            )

        if source_path.resolve() == dest_file_path:
            raise ValueError("Исходный файл уже находится в каталоге backup.")

        shutil.copy2(source_path, dest_file_path)
        sha256_hash = self._calculate_sha256(dest_file_path)
        self._set_read_only(dest_file_path)

        metadata["original_firmware"] = dest_file_path.name
        metadata["sha256"] = sha256_hash
        self._write_metadata(metadata)

        return dest_file_path, sha256_hash

    def get_original_firmware_path(self) -> Path | None:
        """Возвращает путь к защищённому оригиналу прошивки из project.json."""
        if not self.backup_dir or not self.metadata_file or not self.metadata_file.is_file():
            return None

        metadata = self._read_metadata()
        rel_name = metadata.get("original_firmware")
        if not rel_name or not isinstance(rel_name, str):
            return None

        backup_resolved = self.backup_dir.resolve()
        candidate = (backup_resolved / Path(rel_name).name).resolve()
        try:
            candidate.relative_to(backup_resolved)
        except ValueError:
            return None
        return candidate if candidate.is_file() else None

    def save_eeprom_dump(self, source_file_path: str | Path, filename: str = "original_eeprom.hex") -> tuple[Path, str]:
        """Сохраняет дамп EEPROM в backup/ с SHA-256 и Read-Only (как защищённую копию)."""
        if not self.backup_dir or not self.backup_dir.exists() or not self.metadata_file:
            raise RuntimeError("Проект не инициализирован.")
        source_path = Path(source_file_path)
        if not source_path.is_file():
            raise FileNotFoundError(f"Файл дампа EEPROM не найден: {source_path}")
        safe_name = Path(filename).name
        dest = (self.backup_dir / safe_name).resolve()
        dest.relative_to(self.backup_dir.resolve())
        if dest.exists():
            # При повторном чтении EEPROM пишем с суффиксом, не трогая исходный read-only
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            dest = (self.backup_dir / f"eeprom_{stamp}.hex").resolve()
        shutil.copy2(source_path, dest)
        sha = self._calculate_sha256(dest)
        self._set_read_only(dest)
        metadata = self._read_metadata()
        metadata["eeprom_dump"] = dest.name
        metadata["eeprom_sha256"] = sha
        self._write_metadata(metadata)
        return dest, sha

    def get_eeprom_path(self) -> Path | None:
        if not self.backup_dir or not self.metadata_file or not self.metadata_file.is_file():
            return None
        rel_name = self._read_metadata().get("eeprom_dump")
        if not rel_name or not isinstance(rel_name, str):
            return None
        candidate = (self.backup_dir.resolve() / Path(rel_name).name).resolve()
        return candidate if candidate.is_file() else None

    def update_board_settings(
        self,
        *,
        mcu_type: str | None = None,
        board_id: str | None = None,
        f_cpu: int | None = None,
        clear_board: bool = False,
    ) -> dict[str, Any]:
        if not self.metadata_file or not self.metadata_file.is_file():
            raise RuntimeError("Проект не инициализирован.")
        metadata = self._read_metadata()
        if mcu_type:
            metadata["target_mcu"] = str(mcu_type)
        if clear_board:
            metadata["board_id"] = None
        elif board_id is not None:
            metadata["board_id"] = board_id
        if f_cpu is not None:
            metadata["f_cpu"] = int(f_cpu)
        self._write_metadata(metadata)
        return metadata

    def get_metadata(self) -> dict[str, Any]:
        """Возвращает текущие метаданные проекта."""
        if not self.metadata_file or not self.metadata_file.is_file():
            raise RuntimeError("Проект не инициализирован.")
        return self._read_metadata()

    def update_verification_status(
        self,
        asm_bit_exact: bool | None = None,
        io_behavioral: bool | None = None,
    ) -> dict[str, Any]:
        """Обновляет статусы верификации в project.json."""
        if not self.metadata_file or not self.metadata_file.is_file():
            raise RuntimeError("Проект не инициализирован.")
        metadata = self._read_metadata()
        status = metadata.setdefault("verification_status", {})
        if asm_bit_exact is not None:
            status["asm_bit_exact"] = bool(asm_bit_exact)
        if io_behavioral is not None:
            status["io_behavioral"] = bool(io_behavioral)
        self._write_metadata(metadata)
        return metadata

    def save_disasm(self, asm_text: str, filename: str = "firmware.asm") -> Path:
        """Сохраняет отредактированный ассемблерный листинг в каталог disasm."""
        if not self.asm_dir:
            raise RuntimeError("Проект не инициализирован.")
        self.asm_dir.mkdir(parents=True, exist_ok=True)
        out = self.asm_dir / Path(filename).name
        out.write_text(asm_text, encoding="utf-8")
        return out

    def save_reconstructed_cpp(self, cpp_code: str, filename: str = "reconstructed.cpp") -> Path:
        """Сохраняет реконструированный C++ код в каталог reconstructed_src."""
        if not self.src_dir:
            raise RuntimeError("Проект не инициализирован.")
        self.src_dir.mkdir(parents=True, exist_ok=True)
        out = self.src_dir / Path(filename).name
        out.write_text(cpp_code, encoding="utf-8")
        return out

    def save_ai_annotations(self, annotations: Any, filename: str = "ai_annotations.json") -> Path:
        """Сохраняет результаты AI-анализа в каталог disasm."""
        if not self.asm_dir:
            raise RuntimeError("Проект не инициализирован.")
        self.asm_dir.mkdir(parents=True, exist_ok=True)
        out = self.asm_dir / Path(filename).name
        self._atomic_write_json(out, annotations)
        return out

    def get_analysis_db_path(self) -> Path | None:
        """Возвращает путь к файлу постоянной базы анализа disasm/analysis_db.json."""
        if not self.asm_dir:
            return None
        return self.asm_dir / "analysis_db.json"

    def load_analysis_db(self, default_mcu: str = "atmega328p", default_arch: str = "avr"):
        """Загружает AnalysisDB проекта или создаёт новую пустую БД.

        Повреждённый или несовместимый файл не теряется: перед возвратом пустой
        БД он копируется рядом, а описание проблемы кладётся в
        `analysis_db_warning`. Если копию создать не удалось, сохранение БД
        поверх этого файла блокируется.
        """
        from core.analysis.analysis_db import AnalysisDB
        self.analysis_db_warning = ""
        self._analysis_db_locked = None
        db_path = self.get_analysis_db_path()
        if db_path and db_path.is_file():
            try:
                return AnalysisDB.load(db_path)
            except Exception as exc:
                stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
                backup = db_path.with_name(f"{db_path.stem}.corrupt_{stamp}{db_path.suffix}")
                try:
                    shutil.copy2(db_path, backup)
                    outcome = f"Исходный файл сохранён как {backup.name}."
                except OSError as copy_exc:
                    self._analysis_db_locked = db_path
                    outcome = f"Копию создать не удалось ({copy_exc}), поэтому файл не будет перезаписан."
                self.analysis_db_warning = (
                    f"Не удалось прочитать {db_path.name}: {exc}\n{outcome}\n"
                    "Открыта пустая база анализа."
                )
        return AnalysisDB(mcu_type=default_mcu, architecture=default_arch)

    def save_analysis_db(self, db: Any) -> Path:
        """Атомарно сохраняет AnalysisDB в каталог disasm проекта."""
        db_path = self.get_analysis_db_path()
        if db_path is None:
            raise RuntimeError("Проект не инициализирован.")
        if db_path == self._analysis_db_locked:
            raise RuntimeError(f"{db_path.name} не читается и не скопирован: запись заблокирована.")
        return db.save(db_path)

    @staticmethod
    def _calculate_sha256(file_path: Path) -> str:
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                sha256.update(chunk)
        return sha256.hexdigest()

    @staticmethod
    def _set_read_only(file_path: Path) -> None:
        """Кроссплатформенная установка флага Read-Only."""
        mode = file_path.stat().st_mode
        file_path.chmod(mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)

    def _read_metadata(self) -> dict[str, Any]:
        if not self.metadata_file:
            raise RuntimeError("Проект не инициализирован.")
        with open(self.metadata_file, "r", encoding="utf-8") as f:
            return json.load(f)

    def _write_metadata(self, data: dict[str, Any]) -> None:
        if not self.metadata_file:
            raise RuntimeError("Проект не инициализирован.")
        self._atomic_write_json(self.metadata_file, data)

    @staticmethod
    def _atomic_write_json(target: Path, data: Any) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, raw_tmp = tempfile.mkstemp(
            prefix=f".{target.name}.",
            suffix=".tmp",
            dir=str(target.parent),
        )
        tmp_path = Path(raw_tmp)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=4, ensure_ascii=False)
                f.flush()
            os.replace(tmp_path, target)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
