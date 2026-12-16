# core/config_manager.py
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

DEFAULT_SETTINGS = {
    "language": "ru",             # "ru" или "en"
    "theme": "one_dark",          # "one_dark", "matrix", "light"
    "ai_provider": "openai",      # "openai", "anthropic", "deepseek", "ollama"
    "ai_model": "gpt-4o-mini",
    "openai_api_key": "",
    "anthropic_api_key": "",
    "deepseek_api_key": "",
    "custom_api_base": "",
    "custom_toolchain_dir": "",
    "custom_avrdude_path": "",
    "custom_simavr_path": "",
    "default_mcu": "atmega328p",
    "default_baudrate": 115200,
}


class ConfigManager:
    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or (ROOT_DIR / "settings.json")
        self.settings = DEFAULT_SETTINGS.copy()
        self.load()

    def load(self):
        if self.config_path.exists():
            try:
                with open(self.config_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.settings.update(data)
            except Exception:
                pass

    def save(self):
        try:
            with open(self.config_path, "w", encoding="utf-8") as f:
                json.dump(self.settings, f, indent=4, ensure_ascii=False)
        except Exception:
            pass

    def get(self, key: str, default=None):
        return self.settings.get(key, default)

    def set(self, key: str, value):
        self.settings[key] = value
        self.save()


# Глобальный синглтон конфигурации
config = ConfigManager()