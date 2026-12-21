# main.py
import sys
from pathlib import Path

# Гарантируем, что корень проекта добавлен в sys.path ПЕРВЫМ
ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from PySide6.QtWidgets import QApplication
from gui.copyable_message_boxes import install_copyable_message_boxes
from gui.icons import create_app_icon
from gui.splash_screen import AppSplashScreen


def main():
    app = QApplication(sys.argv)
    install_copyable_message_boxes(app)
    app.setApplicationName("MCU Reconstruction IDE")
    app.setWindowIcon(create_app_icon(128))

    splash = AppSplashScreen()
    splash.show()
    splash.set_progress(15, "Загрузка конфигурации...")

    from core.config_manager import config

    splash.set_progress(45, "Проверка AVR toolchain...")
    from core.toolchain_finder import check_avr_toolchain
    toolchain = check_avr_toolchain(
        custom_bin_dir=config.get("custom_toolchain_dir") or None,
        custom_avrdude_path=config.get("custom_avrdude_path") or None,
        custom_simavr_path=config.get("custom_simavr_path") or None,
    )

    splash.set_progress(75, "Построение интерфейса...")
    from gui.main_window import MainWindow
    window = MainWindow(toolchain=toolchain)

    splash.set_progress(100, "Готово к работе!")
    window.show()
    splash.finish(window)

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
