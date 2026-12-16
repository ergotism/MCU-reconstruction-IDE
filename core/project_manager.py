# core/project_manager.py
import os
import sys
import stat
import json
import hashlib
import shutil
from pathlib import Path
from datetime import datetime

class ProjectManager:
    def __init__(self, workspace_dir: str):
        self.workspace_dir = Path(workspace_dir)
        self.current_project_dir: Path | None = None
        self.backup_dir: Path | None = None
        self.asm_dir: Path | None = None
        self.src_dir: Path | None = None
        self.metadata_file: Path | None = None

    def create_project(self, project_name: str, target_mcu: str = "atmega328p") -> Path:
        """Создает структуру нового проекта реверс-инжиниринга"""
        self.current_project_dir = self.workspace_dir / project_name
        self.backup_dir = self.current_project_dir / "backup"
        self.asm_dir = self.current_project_dir / "disasm"
        self.src_dir = self.current_project_dir / "reconstructed_src"
        
        # Создание директорий
        for directory in [self.backup_dir, self.asm_dir, self.src_dir]:
            directory.mkdir(parents=True, exist_ok=True)
            
        self.metadata_file = self.current_project_dir / "project.json"
        
        # Начальные метаданные
        metadata = {
            "project_name": project_name,
            "target_mcu": target_mcu,
            "created_at": datetime.now().isoformat(),
            "original_firmware": None,
            "sha256": None,
            "verification_status": {
                "asm_bit_exact": False,
                "io_behavioral": False
            }
        }
        self._write_metadata(metadata)
        return self.current_project_dir

    def save_original_firmware(self, source_file_path: Path) -> tuple[Path, str]:
        """
        Копирует исходную прошивку в /backup, считает SHA-256 и 
        ставит на файл статус Read-Only на уровне операционной системы.
        """
        if not self.backup_dir or not self.backup_dir.exists():
            raise RuntimeError("Проект не инициализирован.")

        source_file_path = Path(source_file_path)
        dest_file_path = self.backup_dir / f"original_{source_file_path.name}"

        # Копируем файл
        shutil.copy2(source_file_path, dest_file_path)

        # Считаем SHA-256
        sha256_hash = self._calculate_sha256(dest_file_path)

        # Устанавливаем Read-Only права
        self._set_read_only(dest_file_path)

        # Обновляем метаданные проекта
        metadata = self._read_metadata()
        metadata["original_firmware"] = dest_file_path.name
        metadata["sha256"] = sha256_hash
        self._write_metadata(metadata)

        return dest_file_path, sha256_hash

    @staticmethod
    def _calculate_sha256(file_path: Path) -> str:
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            while chunk := f.read(8192):
                sha256.update(chunk)
        return sha256.hexdigest()

    @staticmethod
    def _set_read_only(file_path: Path):
        """Кроссплатформенная установка флага Read-Only"""
        # Снятие битов записи для текущего пользователя, группы и остальных
        mode = file_path.stat().st_mode
        file_path.chmod(mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)

    def _read_metadata(self) -> dict:
        with open(self.metadata_file, "r", encoding="utf-8") as f:
            return json.load(f)

    def _write_metadata(self, data: dict):
        with open(self.metadata_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4, ensure_ascii=False)