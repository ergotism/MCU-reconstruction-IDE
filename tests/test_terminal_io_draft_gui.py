"""Queued I/O-test text uses the existing terminal without writing physical COM."""
from PySide6.QtWidgets import QApplication

from gui.widgets.serial_dock import SerialDockWidget


def test_terminal_draft_is_separate_from_physical_com(monkeypatch):
    app = QApplication.instance() or QApplication([])
    dock = SerialDockWidget()
    sent = []
    monkeypatch.setattr(dock.serial_client, 'send_text', sent.append)
    dock.send_input.setText('G26 S1 P0')
    dock.queue_io_test_line()
    assert dock.io_test_lines == ['G26 S1 P0\n']
    assert not sent
    assert dock.send_input.text() == ''
    dock.hex_send_chk.setChecked(True)
    dock.send_input.setText('47 32 36')
    dock.queue_io_test_line()
    assert dock.io_test_lines == ['G26 S1 P0\n']
    dock.hex_send_chk.setChecked(False)
    dock.send_input.setText('G5 S1000')
    dock.queue_io_test_line()
    assert dock.io_test_lines == ['G26 S1 P0\n', 'G5 S1000\n']
    copy = dock.io_test_lines
    copy.clear()
    assert len(dock.io_test_lines) == 2
    dock.clear_io_test_lines()
    assert not dock.io_test_lines and not sent
    dock.shutdown()
    dock.deleteLater()
    app.processEvents()
