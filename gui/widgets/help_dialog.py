# gui/widgets/help_dialog.py
from PySide6.QtWidgets import QDialog, QTextBrowser, QVBoxLayout


HELP_HTML = """
<h2>Руководство пользователя MCU Reconstruction IDE</h2>
<p>Данный комплекс предназначен для полного цикла реверс-инжиниринга прошивок микроконтроллеров с верификацией на двух уровнях.</p>

<h3>Пошаговый алгоритм работы:</h3>
<ol>
  <li><b>Создание проекта:</b> Нажмите <code>Новый проект</code>, введите имя. Исходные файлы будут сохраняться в защищенной структуре.</li>
  <li><b>Импорт прошивки:</b> Нажмите <code>Открыть .HEX / .BIN</code> или используйте чтение с платы. Исходник автоматически блокируется флагом <i>Read-Only</i> и для него вычисляется хэш <i>SHA-256</i>.</li>
  <li><b>Дизассемблирование и Верификация #1:</b> Нажмите <code>Дизассемблировать (Бит-в-бит)</code>. Программа создаст собираемый листинг GNU ASM и автоматически пересоберет его, гарантируя <b>100% совпадение каждого бита</b>.</li>
  <li><b>AI-Реконструкция:</b> Нажмите <code>Запустить AI-реконструкцию</code>. Модель выполнит анализ функций снизу вверх, проставит комментарии, обнаружит баги (гонки прерываний, переполнения) и сгенерирует эквивалентный C/C++ код.</li>
  <li><b>Компиляция C++:</b> Нажмите <code>Скомпилировать C++</code> для локальной сборки сгенерированного исходника в машинный код.</li>
  <li><b>Верификация #2 (Вход/Выход):</b> Нажмите <code>Верификация Вход/Выход</code>. Эмулятор прогонит оригинал и C++ версию через тестовые сценарии стимулов и сравнит их реакцию.</li>
</ol>

<hr>
<h2>Руководство для разработчиков (Как расширять архитектуру)</h2>
<p>Архитектура построена на паттерне модульных HAL-плагинов:</p>
<ul>
  <li><b>Добавление нового МК (например, STM32 / ARM):</b>
    <ol>
      <li>Создайте профиль в <code>core/mcu_profiles.py</code> с таблицей векторов и размерами памяти.</li>
      <li>Создайте <code>core/backends/arm_backend.py</code>, унаследовав от <code>BaseBackend</code>.</li>
      <li>Реализуйте методы <code>disassemble()</code> и <code>assemble()</code> с вызовом <code>arm-none-eabi-objdump</code> и <code>arm-none-eabi-as</code>.</li>
    </ol>
  </li>
  <li><b>Подключение локальных AI (Ollama):</b> В окне Настроек укажите провайдер <code>ollama</code>, модель <code>codellama</code> и адрес <code>http://localhost:11434</code>.</li>
</ul>
"""


class HelpDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Справка и Документация разработчика")
        self.resize(750, 550)

        lay = QVBoxLayout(self)
        browser = QTextBrowser()
        browser.setHtml(HELP_HTML)
        browser.setStyleSheet("background-color: #1E2227; color: #ABB2BF; font-size: 13px;")
        lay.addWidget(browser)
        