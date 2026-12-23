"""Make all QMessageBox dialogs copyable without changing every call site."""

from __future__ import annotations

from PySide6.QtCore import QEvent, QObject, Qt
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import QApplication, QGridLayout, QLabel, QMessageBox, QTextBrowser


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
        self._make_long_text_scrollable(box)
        button = box.addButton("Копировать / Copy", QMessageBox.ButtonRole.ActionRole)
        button.setToolTip("Скопировать текст сообщения и подробности в буфер обмена")
        button.clicked.connect(lambda _checked=False, msg_box=box: self._copy_contents(msg_box))
        shortcut = QShortcut(QKeySequence("Ctrl+Shift+C"), box)
        shortcut.activated.connect(lambda msg_box=box: self._copy_contents(msg_box))
        box.setProperty(self._PROPERTY, True)

    @staticmethod
    def _make_long_text_scrollable(box: QMessageBox) -> None:
        text = box.text() or ""
        if len(text) < 1200 and text.count("\n") < 24:
            return
        layout = box.layout()
        if not isinstance(layout, QGridLayout):
            return
        label = next(
            (child for child in box.findChildren(QLabel) if child.objectName() == "qt_msgbox_label"),
            None,
        )
        if label is None:
            return
        item_index = layout.indexOf(label)
        if item_index < 0:
            return
        row, column, row_span, column_span = layout.getItemPosition(item_index)
        screen = QApplication.primaryScreen()
        available = screen.availableGeometry() if screen else None
        max_height = max(180, int(available.height() * 0.58)) if available else 420
        max_width = max(360, int(available.width() * 0.82)) if available else 760

        viewer = QTextBrowser(box)
        viewer.setObjectName("copyableMessageTextBrowser")
        viewer.setPlainText(text)
        viewer.setReadOnly(True)
        viewer.setLineWrapMode(QTextBrowser.LineWrapMode.WidgetWidth)
        viewer.setMinimumHeight(min(180, max_height))
        viewer.setMaximumHeight(max_height)
        viewer.setMinimumWidth(min(520, max_width))
        viewer.setMaximumWidth(max_width)
        viewer.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        layout.removeWidget(label)
        # Keep Qt's internal label alive: QMessageBox.text() reads from it and
        # is used by the Copy action even when the visible content is a browser.
        # Hidden, or it keeps painting its full text under the view and buttons.
        label.hide()
        layout.addWidget(viewer, row, column, row_span, column_span)
        box.setMaximumSize(max_width + 80, max_height + 180)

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
