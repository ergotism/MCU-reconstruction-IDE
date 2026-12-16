# gui/icons.py
from PySide6.QtCore import Qt, QRectF
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPen, QPixmap


def create_app_icon(size: int = 256) -> QIcon:
    """Генерирует высокодетализированную иконку микроконтроллера/чипа с подсветкой"""
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.transparent)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)

    # 1. Тень и корпус чипа (Темный металлик)
    margin = size * 0.15
    chip_rect = QRectF(margin, margin, size - 2 * margin, size - 2 * margin)

    path = QPainterPath()
    path.addRoundedRect(chip_rect, size * 0.08, size * 0.08)
    painter.fillPath(path, QColor("#1E222B"))

    # Обводка чипа (Неоновый акцент)
    pen = QPen(QColor("#61AFEF"), size * 0.02)
    painter.setPen(pen)
    painter.drawPath(path)

    # 2. Выводы чипа (Pins)
    pin_pen = QPen(QColor("#E5C07B"), size * 0.025)
    pin_pen.setCapStyle(Qt.RoundCap)
    painter.setPen(pin_pen)
    
    num_pins = 6
    step = chip_rect.height() / (num_pins + 1)
    for i in range(1, num_pins + 1):
        y = chip_rect.top() + i * step
        # Слева
        painter.drawLine(int(margin * 0.4), int(y), int(margin), int(y))
        # Справа
        painter.drawLine(int(size - margin), int(y), int(size - margin * 0.4), int(y))

    # 3. Символ ядра (Стилизованная буква МК / Шестеренка и молния)
    painter.setPen(QColor("#98C379"))
    font = QFont("Consolas", int(size * 0.22), QFont.Bold)
    painter.setFont(font)
    painter.drawText(chip_rect, Qt.AlignCenter, "MCU\nAI")

    # Точка ориентации чипа (Pin 1 dot)
    painter.setBrush(QColor("#E06C75"))
    painter.setPen(Qt.NoPen)
    dot_radius = size * 0.03
    painter.drawEllipse(
        int(chip_rect.left() + size * 0.05),
        int(chip_rect.top() + size * 0.05),
        int(dot_radius * 2),
        int(dot_radius * 2),
    )

    painter.end()
    return QIcon(pixmap)