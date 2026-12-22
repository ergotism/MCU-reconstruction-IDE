"""Общая настройка тестов."""
import gc


def pytest_sessionfinish(session, exitstatus):
    """Уничтожает оставшиеся Qt-окна до финализации интерпретатора.

    Без этого PySide6 разрушает сотни виджетов в произвольном порядке и процесс
    периодически падает (SIGSEGV/SIGABRT) уже после успешного прохождения тестов.
    """
    try:
        from PySide6.QtCore import QCoreApplication, QEvent
        from PySide6.QtWidgets import QApplication
    except ImportError:
        return
    app = QApplication.instance()
    if app is None:
        return
    for widget in app.topLevelWidgets():
        widget.close()
        widget.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    app.processEvents()
    gc.collect()
