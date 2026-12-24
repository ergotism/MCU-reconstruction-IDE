# gui/widgets/help_dialog.py
from PySide6.QtWidgets import QDialog, QTextBrowser, QVBoxLayout


HELP_HTML = """
<h2>Руководство пользователя MCU Reconstruction IDE</h2>
<p>Комплекс для реверс-инжиниринга прошивок микроконтроллеров с верификацией на двух уровнях.</p>

<h3>Пошаговый алгоритм работы:</h3>
<ol>
  <li><b>Создание или открытие проекта:</b> Нажмите <code>Новый проект</code> (или <code>Открыть проект</code>). Запуск IDE выполняется через <code>python main.py</code>.</li>
  <li><b>Импорт прошивки:</b> Нажмите <code>Открыть .HEX / .BIN</code> или <code>Считать с платы</code> (через <code>avrdude</code>). Оригинал сохраняется в <code>backup/</code> с флагом <i>Read-Only</i> и контрольной суммой <i>SHA-256</i>.</li>
  <li><b>Дизассемблирование и Верификация #1:</b> Нажмите <code>Дизассемблировать (Бит-в-бит)</code>. Создаётся пересобираемый листинг GNU ASM (включая многосегментные Intel HEX) и выполняется побитовая сверка. После правок ASM нажмите <code>Пересобрать ASM</code>.</li>
  <li><b>AI-Реконструкция:</b> Нажмите <code>Запустить AI-реконструкцию</code>. Внутренний AI-агент анализирует функции снизу вверх, предлагает имена, переменные, предупреждения о багах и синтезирует C/C++ код. Результаты сохраняются в <code>disasm/ai_annotations.json</code> и <code>reconstructed_src/reconstructed.cpp</code>.</li>
  <li><b>Отдельный I/O-кандидат из IR:</b> На вкладке <code>IR-скелет</code> нажмите <code>C++ для I/O…</code>. В редактор попадёт компилируемый C++ с именами распознанных аппаратных регистров, обзором статических I/O-обращений по функциям и структурированными циклами только при однозначном CFG. При открытом проекте прежний C++ сохраняется в резервную копию перед заменой. Это не восстановление исходного скетча и не доказательство сохранения времени.</li>
  <li><b>Компиляция C++:</b> Нажмите <code>Скомпилировать C++</code> (выполняется в фоне через <code>avr-g++</code> / <code>avr-gcc</code> с базовой проверкой директив <code>#include</code> / <code>.incbin</code>).</li>
  <li><b>Сравнение I/O:</b> Выберите схему и сценарий, затем запустите <code>Автотест I/O (управляемая SimulIDE)…</code> для исходного и отдельно собранного HEX. Подайте пользовательские команды через терминал после подтверждённого старта, проверьте RX, UART и VCD. Совпадение текста или успешная компиляция сами по себе не доказывают совпадение выходов и тайминга; ранний вход до включения UART — отдельная диагностика.</li>
</ol>

<hr>
<h2>Подключение локальных и облачных моделей</h2>
<ul>
  <li><b>Приватность:</b> В <code>Настройки → AI &amp; LLM</code> доступен флаг <b>Только локально</b>, жёстко блокирующий отправку данных на внешние URL.</li>
  <li><b>Ollama:</b> выберите провайдер <code>ollama</code>, укажите имя модели (например, <code>qwen2.5-coder</code> — префикс <code>ollama/</code> добавляется автоматически) и адрес <code>http://localhost:11434</code>.</li>
  <li><b>Пути к утилитам:</b> в <code>Настройки → Тулчейн</code> можно задать каталог AVR binutils/GCC, а также прямые пути к <code>avrdude</code> и <code>simavr</code>.</li>
</ul>

<hr>
<h2>Внутренний AI-агент и слои аннотаций</h2>
<ul>
  <li><b>База анализа:</b> хранится в <code>disasm/analysis_db.json</code> (атомарное сохранение, отделена от оригинала в <code>backup/</code>).</li>
  <li><b>Приоритет слоёв:</b> <code>user &gt; imported &gt; ai</code>. Внутренний AI-агент (вкладка <b>AI-Агент</b>) пишет строго в слой <code>ai</code> и не перезаписывает ваши правки. Подтвердить предложение агента в <code>user</code> можно на вкладке <b>Символы</b>.</li>
  <li><b>Undo / Redo:</b> каждый запуск агента объединяется в одну транзакцию и откатывается одним нажатием (<code>Правка → Отменить правку анализа</code>, <code>Ctrl+Alt+Z</code> / <code>Ctrl+Alt+Y</code>).</li>
  <li><b>Режим «Только чтение»:</b> скрывает и блокирует все изменяющие инструменты агента.</li>
  <li><b>Чекбокс «Аннотации»:</b> накладывает комментарии и переименования поверх ASM без изменения исходного <code>firmware.asm</code>.</li>
</ul>

<hr>
<h2>Поддержка нескольких архитектур МК и ЭБУ</h2>
<ul>
  <li>В панели инструментов выберите профиль: AVR (<code>atmega328p</code>, <code>atmega2560</code>, <code>attiny85</code>), ARM Cortex-M (<code>stm32f103c8</code>, <code>stm32f407vg</code>), RISC-V (<code>esp32c3</code>), ЭБУ TriCore (<code>tc1796_ecu</code>) и PowerPC (<code>mpc5554_ecu</code>).</li>
  <li><b>Бэкенды:</b> <code>AVRBackend</code> (полный round-trip бит-в-бит), <code>GenericObjdumpBackend</code>, <code>CapstoneBackend</code> (опционально: <code>pip install capstone</code>), <code>RizinBackend</code> и <code>GhidraHeadlessBackend</code>. Пути настраиваются в <code>Настройки → Тулчейн и железо</code>.</li>
</ul>

<hr>
<h2>Расширение архитектуры</h2>
<ul>
  <li>Добавьте профиль МК в <code>core/mcu_profiles.py</code>.</li>
  <li>Реализуйте бэкенд в <code>core/backends/</code>, унаследовав от <code>BaseBackend</code> (<code>check_tools</code>, <code>disassemble</code>, <code>assemble</code>, <code>round_trip_verify</code>).</li>
</ul>
"""


class HelpDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Справка и Документация разработчика")
        self.resize(750, 560)

        lay = QVBoxLayout(self)
        browser = QTextBrowser(self)
        browser.setHtml(HELP_HTML)
        lay.addWidget(browser)
