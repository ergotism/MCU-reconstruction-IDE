# main.py
import sys
import time
from pathlib import Path

# Гарантируем, что корень проекта добавлен в sys.path ПЕРВЫМ
ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from PySide6.QtWidgets import QApplication
from gui.splash_screen import AppSplashScreen
from gui.icons import create_app_icon


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("MCU Reconstruction IDE")
    app.setWindowIcon(create_app_icon(128))

    # 1. Показываем экран заставки (Splash Screen)
    splash = AppSplashScreen()
    splash.show()
    app.processEvents()

    # 2. Поэтапная инициализация подсистем
    splash.set_message("Загрузка конфигурации...")
    app.processEvents()
    time.sleep(0.1)

    splash.set_message("Проверка AVR toolchain...")
    from core.toolchain_finder import check_avr_toolchain
    check_avr_toolchain()
    app.processEvents()
    time.sleep(0.1)

    splash.set_message("Построение интерфейса...")
    from gui.main_window import MainWindow
    window = MainWindow()
    app.processEvents()
    time.sleep(0.15)

    splash.set_message("Готово к работе!")
    app.processEvents()
    time.sleep(0.15)

    # 3. Открываем главное окно
    window.show()
    splash.finish(window)

    sys.exit(app.exec())


if __name__ == "__main__":
    main()