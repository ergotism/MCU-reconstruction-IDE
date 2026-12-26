# AVR: комплексный диагностический прогон гипотез (не equivalence PASS)

`tools/verify_asm_before_cpp_io.py` добавляет ранний бинарный контроль
**experimental reference HEX → disassembly ASM → reassembled HEX**. Он
проверяет карту байтов прошивки, а не текст HEX: другая сериализация Intel HEX
не считается отличием. Если карта совпала, повторная I/O-симуляция ровно той
же Flash не может локализовать потерю в ASM и пропускается. Это **не**
доказательство корректности дизассемблированного семантического ASM для
произвольного редактирования и **не** доказательство соответствия C++.
В [CI 51904012588](https://github.com/ergotism/MCU-reconstruction-IDE/actions/runs/51904012588)
для experimental `convey15` reference на ATmega2560 круговая сборка завершилась
`exact_loaded_image`: сравнение карты прошивки бит-в-бит — 100%, исходный
SHA HEX `876fc812…`, reasm-файл имеет **другой текстовый SHA** `31011691…`
(допустимое различие сериализации). ASM→I/O повтор для этого образа не
потребовался; многомиллисекундное расхождение reference↔C++ тем самым
нельзя приписать несовпадению обратной сборки ASM. Это не доказывает, что
исходный HEX тождествен прошивке реального устройства.
Если обратная сборка отличается, отдельный этап запускает оригинал и reasm
на одних и тех же *уже аттестованных post-ready* I6/G5 и активном G26/D38
сценариях. Результаты хранятся отдельно от сравнения original↔C++;
отсутствие ответа, сценария, инструмента или отчёта — `not_verified`.
Сравнение reasm↔C++ без original намеренно не заменяет основной контроль.

Комплексный индекс `tools/collect_avr_hypothesis_evidence.py` собирается **в
том же запуске** pinned SR2/AVR toolchain по завершении основных двух-HEX
диагностик и сохраняется как `hypothesis-evidence/index.json` в артефакте
`simulide-two-hex-uart-diagnostic`. Каждая запись содержит пути и SHA-256
исходных JSON, их размер, ограниченные поля состояния и `conclusion:
not_inferred`. Исходные JSON/трассы остаются в этом же CI-артефакте;
индекс не подменяет сырые измерения и не объявляет подтверждение гипотезы
по наличию файла. В индексе заявлены границы UART и RX ISR, активные GPIO,
повторяемость same-HEX, пробные dead-SREG и pop24 изменения, копирование
Flash/SRAM и порядок lookup, совместный доступ регистров/живость флагов,
независимые UART/Arduino fixtures, PC-покрытие, оси и ошибочная команда.
В полном [CI 51905322978](https://github.com/ergotism/MCU-reconstruction-IDE/actions/runs/51905322978)
оба независимых AVR round-trip fixtures (ATmega328P и ATmega2560) прошли
host tests, а pinned SR2 сохранил артефакт
`simulide-two-hex-uart-diagnostic` (~14,9 MB) с ASM summary и индексом:
**18/18 перечисленных источниковых групп записаны**, `not_verified: []`
*на уровне доступности перечисленных JSON*, не на уровне универсальной
проверки гипотез. Сопутствующий двух-HEX CI успешен как диагностический;
результаты I/O по-прежнему не укладываются в заданный допуск к reference.
Отсутствующие или повреждённые данные помечаются `not_verified`; `recorded`
означает **только существующее диагностическое измерение**. Проверки не
могут установить все возможные причины издержек или универсальную
эквивалентность произвольных Arduino HEX и схем.

Для локального использования с AVR toolchain: `python
 tools/verify_asm_before_cpp_io.py --original path/to/reference.hex --output
 path/to/roundtrip --mcu atmega2560`. Для существующего индекса данных:
`python tools/collect_avr_hypothesis_evidence.py --root path/to/evidence
--output path/to/index.json --revision HEAD --runner-revision pinned`.
Отдельный `--observe-existing` требует `--runner`, `--circuit`, `--circ-id`
и один или несколько `--scenario name=path` и применяется только при
различных бинарных картах и неизменных SHA входных HEX.
