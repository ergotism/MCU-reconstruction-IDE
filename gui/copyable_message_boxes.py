"""Make all QMessageBox dialogs copyable without changing every call site."""

from __future__ import annotations

from PySide6.QtCore import QEvent, QObject, Qt
from PySide6.QtWidgets import QApplication, QLabel, QMessageBox


class CopyableMessageBoxFilter(QObject):
    """Adds selectable text and a Copy button to every QMessageBox in the app."""

    _PROPERTY = "mcu_copy_button_installed"

    def eventFilter(self, watched, event):  # noqa: N802 - Qt API name
        if isinstance(watched, QMessageBox) and event.type() == QEvent.Type.Show:
            self._make_copyable(watched)
        return False

    def _make_copyable(self, box: QMessageBox) -> None:
        for label in box.findChildren(QLabel):
            label.setTextInteractionFlags(
                label.textInteractionFlags()
                | Qt.TextInteractionFlag.TextSelectableByMouse
                | Qt.TextInteractionFlag.TextSelectableByKeyboard
            )

        if box.property(self._PROPERTY):
            return
        button = box.addButton("Копировать / Copy", QMessageBox.ButtonRole.ActionRole)
        button.setToolTip("Скопировать текст сообщения и подробности в буфер обмена")
        button.clicked.connect(lambda _checked=False, msg_box=box: self._copy_contents(msg_box))
        box.setProperty(self._PROPERTY, True)

    @staticmethod
    def _copy_contents(box: QMessageBox) -> None:
        parts = [part.strip() for part in (
            box.windowTitle(),
            box.text(),
            box.informativeText(),
            box.detailedText(),
        ) if part and part.strip()]
        QApplication.clipboard().setText("\n\n".join(parts))


def install_copyable_message_boxes(app: QApplication) -> CopyableMessageBoxFilter:
    """Install and retain the app-wide QMessageBox copyability filter."""
    existing = getattr(app, "_copyable_message_box_filter", None)
    if existing is not None:
        return existing
    event_filter = CopyableMessageBoxFilter(app)
    app.installEventFilter(event_filter)
    app._copyable_message_box_filter = event_filter
    return event_filter
