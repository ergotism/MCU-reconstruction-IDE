from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QLabel, QMessageBox, QTextBrowser

from gui.copyable_message_boxes import install_copyable_message_boxes


def test_message_box_text_can_be_selected_and_copied():
    app = QApplication.instance() or QApplication([])
    install_copyable_message_boxes(app)

    box = QMessageBox()
    box.setWindowTitle("Test title")
    box.setText("Main message")
    box.setInformativeText("Extra information")
    box.setDetailedText("Detailed traceback")
    box.show()
    app.processEvents()

    copy_button = next(button for button in box.buttons() if "Copy" in button.text())
    assert all(
        label.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse
        for label in box.findChildren(QLabel)
        if label.text()
    )

    copy_button.click()
    copied = app.clipboard().text()
    assert "Test title" in copied
    assert "Main message" in copied
    assert "Extra information" in copied
    assert "Detailed traceback" in copied
    box.close()


def test_long_message_uses_scrollable_view_and_copy_button_stays_available():
    app = QApplication.instance() or QApplication([])
    install_copyable_message_boxes(app)

    long_text = "\n".join(f"Diagnostic line {index}: warning detail" for index in range(120))
    box = QMessageBox()
    box.setWindowTitle("Long compiler output")
    box.setText(long_text)
    box.show()
    app.processEvents()

    viewer = box.findChild(QTextBrowser, "copyableMessageTextBrowser")
    assert viewer is not None
    assert viewer.verticalScrollBar().maximum() > 0
    assert not box.findChild(QLabel, "qt_msgbox_label").isVisible()
    copy_button = next(button for button in box.buttons() if "Copy" in button.text())
    copy_button.click()
    assert "Diagnostic line 119" in app.clipboard().text()
    box.close()
