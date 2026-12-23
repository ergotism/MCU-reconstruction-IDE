# core/config_manager.py
import json
import logging
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

logger = logging.getLogger(__name__)

APP_CONFIG_DIR_NAME = "MCUReconstructionIDE"
LEGACY_CONFIG_PATH = ROOT_DIR / "settings.json"

DEFAULT_SETTINGS: dict[str, Any] = {
    "language": "ru",             # "ru" или "en"
    "theme": "dark",              # "dark", "midnight_blue", "matrix", "light"
    "ai_provider": "offline",     # "offline", "openai", "anthropic", "deepseek", "ollama"
    "ai_model": "gpt-4o-mini",
    "ai_timeout": 60,             # таймаут запроса к LLM в секундах
    "local_only": False,          # строгий запрет отправки данных на внешние URL
    "analysis_verbosity": "compact",        # "compact" или "verbose"
    "analysis_substitute_operands": False,  # подменять SFR/имена в overlay ASM
    "analysis_hide_auto": False,            # скрывать слой [AUTO] в overlay ASM
    "openai_api_key": "",
    "anthropic_api_key": "",
    "deepseek_api_key": "",
    "custom_api_base": "",
    "custom_toolchain_dir": "",
    "custom_avrdude_path": "",
    "custom_simavr_path": "",
    "custom_simulide_path": "",
    "simulide_automation_runner": "",  # отдельная управляемая сборка; НЕ обычный simulide.exe
    "simulide_circuit_path": "",
    "custom_arm_toolchain_dir": "",
    "custom_rizin_path": "",
    "custom_ghidra_dir": "",
    "preferred_backend": "auto",  # "auto", "avr", "objdump", "capstone", "rizin", "ghidra"
    "agent_max_steps": 12,
    "agent_mode": "auto",         # "auto", "native_tools", "json_loop"
    "agent_review_before_apply": True,
    "git_auto_commit": True,      # авто-коммиты, только если Git включён в проекте
    "default_mcu": "atmega328p",
    "default_baudrate": 115200,
}

# Устаревшее имя темы -> каноническое имя в ThemeManager
_THEME_ALIASES = {
    "one_dark": "dark",
}


def get_default_config_dir() -> Path:
    """Возвращает каталог пользовательских настроек ОС (вне папки репозитория)."""
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        if appdata:
            return Path(appdata) / APP_CONFIG_DIR_NAME
        return Path.home() / "AppData" / "Roaming" / APP_CONFIG_DIR_NAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_CONFIG_DIR_NAME
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / "mcu-reconstruction-ide"
    return Path.home() / ".config" / "mcu-reconstruction-ide"


def get_default_tools_dir() -> Path:
    """Возвращает каталог локально установленных внешних утилит (Rizin/rz-ghidra и др.)."""
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if local_app:
            return Path(local_app) / APP_CONFIG_DIR_NAME / "tools"
        return Path.home() / "AppData" / "Local" / APP_CONFIG_DIR_NAME / "tools"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_CONFIG_DIR_NAME / "tools"
    xdg_data = os.environ.get("XDG_DATA_HOME")
    if xdg_data:
        return Path(xdg_data) / "mcu-reconstruction-ide" / "tools"
    return Path.home() / ".local" / "share" / "mcu-reconstruction-ide" / "tools"


class ConfigManager:
    def __init__(self, config_path: Path | None = None):
        self._explicit_path = config_path is not None
        self.config_path = (
            Path(config_path)
            if config_path is not None
            else (get_default_config_dir() / "settings.json")
        )
        self.settings = DEFAULT_SETTINGS.copy()
        self.load()

    def load(self) -> None:
        source_path = self.config_path
        if not source_path.exists() and not self._explicit_path and LEGACY_CONFIG_PATH.exists():
            source_path = LEGACY_CONFIG_PATH
            logger.warning(
                "Обнаружен устаревший файл настроек в корне проекта (%s). "
                "При следующем сохранении настройки будут записаны в %s; "
                "удалите старый файл вручную, чтобы не хранить API-ключи рядом с кодом.",
                LEGACY_CONFIG_PATH,
                self.config_path,
            )

        if not source_path.exists():
            return

        try:
            with open(source_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception as exc:
            logger.warning("Не удалось загрузить настройки из %s: %s", source_path, exc)
            return

        if not isinstance(data, dict):
            logger.warning(
                "Файл настроек %s имеет некорректный формат (ожидался JSON-объект).",
                source_path,
            )
            return

        self.settings.update(data)
        theme = self.settings.get("theme")
        if isinstance(theme, str) and theme in _THEME_ALIASES:
            self.settings["theme"] = _THEME_ALIASES[theme]

    def save(self) -> bool:
        """Атомарно сохраняет настройки с ограниченными правами (0o600 на POSIX)."""
        parent = self.config_path.parent
        tmp_path: Path | None = None
        try:
            if os.name == "posix":
                parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            else:
                parent.mkdir(parents=True, exist_ok=True)

            fd, raw_tmp = tempfile.mkstemp(
                prefix=f".{self.config_path.name}.",
                suffix=".tmp",
                dir=str(parent),
            )
            tmp_path = Path(raw_tmp)
            if os.name == "posix":
                os.chmod(tmp_path, 0o600)

            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.settings, f, indent=4, ensure_ascii=False)
                f.flush()

            os.replace(tmp_path, self.config_path)
            tmp_path = None
            return True
        except Exception as exc:
            logger.error("Не удалось сохранить настройки в %s: %s", self.config_path, exc)
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            return False

    def get(self, key: str, default: Any = None) -> Any:
        return self.settings.get(key, default)

    def set(self, key: str, value: Any) -> bool:
        if key == "theme" and isinstance(value, str) and value in _THEME_ALIASES:
            value = _THEME_ALIASES[value]
        self.settings[key] = value
        return self.save()

    def update(self, values: dict[str, Any]) -> bool:
        """Пакетно обновляет несколько параметров за одну запись на диск."""
        for key, value in values.items():
            if key == "theme" and isinstance(value, str) and value in _THEME_ALIASES:
                value = _THEME_ALIASES[value]
            self.settings[key] = value
        return self.save()


# Глобальный синглтон конфигурации
config = ConfigManager()
