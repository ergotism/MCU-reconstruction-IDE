# MCU Reconstruction IDE

Настольная IDE (Python + PySide6) для безопасного реверс-инжиниринга, побитово точного дизассемблирования, анализа и реконструкции прошивок микроконтроллеров и ЭБУ (с упором на 8-битные **AVR / Arduino** и read-only поддержкой **ARM Cortex-M, RISC-V, Infineon TriCore, NXP PowerPC**).

### Ключевые принципы
- **Офлайн по умолчанию (`ai_provider = "offline"`):** приложение не требует API-ключей и не выходит в интернет без вашего явного действия. AI-реконструкция и AI-агент подключаются опционально (локальный Ollama или облачные API).
- **Неприкосновенность оригинала:** считанный дамп или открытый `.hex`/`.bin` сохраняется в `backup/` с атрибутом **Read-Only** и SHA-256 (в нижнем регистре). Исходный `disasm/firmware.asm` никогда не портится аннотациями — все комментарии, переименования и подмены имён накладываются визуальным слоем (overlay).
- **Слои аннотаций и Undo/Redo:** `user > imported > ai > auto`. Ручная разметка пользователя всегда имеет высший приоритет и не перезаписывается автоанализом или AI.
- **Ручной запуск автоанализа:** детерминированный статический анализ всегда запускается по кнопке, а не автоматически после дизассемблирования.
- **Защита бутлоадера и безопасность CLI:** при прошивке через бутлоадер проверяется граница приложения; все внешние команды (`avrdude`, `avr-*`, `git`, `rizin`) запускаются напрямую массивом аргументов без `shell=True` и с таймаутами.

---

## Оглавление

1. [Что можно делать в приложении](#1-что-можно-делать-в-приложении)
2. [Как начать работу](#2-как-начать-работу)
3. [Как пользоваться](#3-как-пользоваться)
4. [Как вести разработку под приложение](#4-как-вести-разработку-под-приложение)
5. [Как добавлять новые микроконтроллеры](#5-как-добавлять-новые-микроконтроллеры)
6. [Как добавлять новые инструменты анализа](#6-как-добавлять-новые-инструменты-анализа)
7. [Чего ещё нет и что нужно доработать](#7-чего-ещё-нет-и-что-нужно-доработать)

---

## 1. Что можно делать в приложении

- **Работать с железом AVR через `avrdude`:**
  - считывать Flash, EEPROM, Lock- и Fuse-биты (включая UPDI `fuse0..fuse8` для ATmega4809);
  - записывать прошивку с проверкой верификации, 1200-bps reset touch (Leonardo / Micro / Pro Micro / Nano Every) и защитой области бутлоадера;
  - использовать **19 готовых пресетов плат Arduino** и **14 программаторов** (`arduino`, `wiring`, `avr109`, `urclock`, `jtag2updi`, `serialupdi`, `xplainedmini_updi`, `usbasp`, `usbtiny`, `avrispmkII`, `stk500v1`, `stk500v2`, `atmelice_isp`, `atmelice_updi`).
- **Инспектировать бинарные образы (`BinaryInspector`):**
  - загружать Intel HEX и BIN с защитой от переполнения памяти по размеру файла и адресным разрывам;
  - просматривать строки (ASCII, UTF-16LE, UTF-16BE) с переходом в Hex-дамп;
  - изучать Hex-дамп, декодирование `u16/u32` (LE/BE) и карту энтропии Шеннона по блокам.
- **Дизассемблировать и проверять совпадение бит-в-бит:**
  - **AVR (`avr`):** полный цикл *round-trip* (`disassemble → avr-as → avr-ld → verify_bit_exact`), сохраняющий 100% совпадение байт при правке комментариев и сборке обратно;
  - **Мультиархитектурный режим (Read-Only):** `objdump`, `capstone`, `rizin`, `ghidra` (автовыбор доступного бэкенда для выбранного профиля МК).
- **Выполнять детерминированный статический автоанализ без AI:**
  - расшифровка SFR (I/O, ext I/O, AVRxt), битов, битовых масок (предделители таймеров и АЦП, формат кадра UART, таймаут WDT) и пинов Arduino (например, `PORTB.5 → D13`);
  - сбор перекрёстных ссылок (**Xrefs**, включая ветки `switch` и `data`), поиск SRAM-переменных и 16-битных пар (прямой и обратный порядок байт), пометка переменных, разделяемых с ISR;
  - внутрипроцедурный **Data-Flow** анализ (распространение констант с учётом CFG, 16-битных пар, переноса `subi`/`sbci` и вызовов, backward liveness) и вывод прототипов **AVR-GCC ABI** (аргументы/возврат в `r25:r16`, стековые фреймы `Y`, аннотация константных аргументов на вызовах);
  - распознавание идиом (критические секции `in SREG / cli / out SREG`, `wdr`, `sleep`, `reti`, CRT-пролог, расчёт baudrate `UBRRn` по `F_CPU`, короткие задержки `sbiw + brne` и вложенные `_delay_ms`, циклы ожидания polling/halt), привязка строк, детектор `switch/case` (`ijmp`/таблица переходов и каскады `cpi+breq`), структур (`ldd`/`std`) и таблиц во Flash (`PROGMEM` через `lpm`/`elpm`);
  - автоименование `sub_XXXX` по используемой периферии, сводки функций с Xrefs и находки `isr_nesting` (`sei` внутри ISR), `isr_race` (неатомарный доступ к 16-битной переменной без `cli`) и `wdt_busy_wait` (циклы ожидания и `rjmp .` без `wdr` при активном Watchdog);
  - распознавание стандартных функций **`avr-libc` / `libgcc` / Arduino Core** по маскированным байтовым и мнемоническим сигнатурам (плюс загрузка пользовательских `.json`-сигнатур);
  - импорт символов из **`.elf`** (ELF32/ELF64, LE/BE, чистый Python, с маппингом AVR Flash/SRAM/EEPROM), **`.map`** (GNU `ld`) и **`.sym`** (`nm`) в слой `imported` (ниже `user`, выше `ai`/`auto`);
  - безопасная загрузка официальных описаний периферии **ATDF** (AVR) и **CMSIS-SVD** (ARM Cortex-M / RISC-V, с блокировкой `DOCTYPE`/`ENTITY`) для расшифровки дополнительных SFR и 32-битных MMIO-регистров;
  - бинарный diff двух прошивок (`.hex`/`.bin`) и **«вычитание пустого скетча»** Arduino (позиционно-независимые отпечатки функций ASM, выделение уникального пользовательского кода и пометка тегами в `AnalysisDB`);
  - переключение детализации (**«Компактный» / «Подробный»**), визуальной подмены операндов (**«Подменять имена»**) и скрытия слоя **`[AUTO]`**.
- **Декомпилировать и восстанавливать C/C++:**
  - генерировать оффлайн компилируемый **C-скелет** из `AnalysisDB`;
  - строить **ASM-скелет** и **IR-скелет** достижимого кода, а для классических AVR переводить IR в C++ (**«C++ из IR»**) с отказом на всём, что нельзя перевести честно;
  - получать **«Точный C++»**: исходные инструкции с метками в asm-блоке, те же байты и тайминг после сборки (классические AVR и ATmega4809);
  - указывать в начале C++, **какими пинами прошивка управляет и какие читает** (статический анализ машинного кода без AI);
  - декомпилировать выбранную функцию в псевдо-C через **Rizin + `rz-ghidra`** (без Java и без полной Ghidra);
  - быстро проверять синтаксис (`avr-g++ -fsyntax-only -Wall -Wextra`) и собирать C++ в `.hex` с проверкой безопасности директив `check_cpp_safety()`;
  - при наличии `simavr` запускать поведенческую I/O-верификацию (без `simavr` честно выводится `NOT VERIFIED`).
- **Комфортно редактировать ASM и C++:**
  - панель поиска/замены (`Ctrl+F` / `Ctrl+H`, учёт регистра `Aa`, регулярные выражения `.*`, счётчик совпадений);
  - подсветка текущей строки, парных скобок, всех вхождений слова под курсором и тегов слоёв `[USER]`, `[AUTO]`, `[AI]`, `[IMPORTED]`, `[PROTO]`, `[TAGS]`;
  - закладки на адреса (сохраняются в `AnalysisDB`), переходы `Ctrl+Click` / `F12` / `Enter`, история переходов `←` / `→` (`Alt+Left` / `Alt+Right`), диалог `Xrefs`, оглавление функций/ISR/структур для C++.
- **Вести историю правок в Git проекта (с AI и без AI):**
  - отдельное немодальное окно **«Git проекта»** (`Ctrl+Shift+G`) с изолированным репозиторием внутри папки проекта (каталог `backup/` исключён и защищён);
  - встроенный безопасный **Git-терминал** (кнопка **«Терминал Git»**) и запуск системного терминала ОС.
- **Работать с UART / Serial-терминалом:** встроенный док-терминал со скоростью **от 300 до 1 000 000 бод** (и произвольными значениями в этом диапазоне).
- **Опционально использовать AI:**
  - **AI-реконструкция** (`AIOrchestrator`) и **внутренний AI-агент** (`FirmwareAgent`, режимы `native_tools` / `json_loop` / `auto`, 14 инструментов: 8 read-only и 6 write строго в слой `"ai"`, режим Read-Only и диалог ревью **«Было → Стало»** перед применением);
  - поддержка `ollama`, `openai`, `anthropic`, `deepseek`, а также `custom_api_base` и переключателя `local_only`.
- **Настраивать внешний вид и язык:** 4 темы (`dark`, `midnight_blue`, `matrix`, `light`) и 2 языка интерфейса (`ru`, `en`).

### Поддерживаемые профили МК (14)

| Ключ | Архитектура | Плата / описание | Flash | SRAM | EEPROM | Режим |
|---|---|---|---:|---:|---:|---|
| `atmega328p` | `avr` | Arduino Uno / Nano / Pro Mini | 32 КБ | 2 КБ | 1 КБ | Round-Trip + Dump/Flash |
| `atmega328pb` | `avr` | Nano / Uno клоны (2×UART/SPI/TWI) | 32 КБ | 2 КБ | 1 КБ | Round-Trip + Dump/Flash |
| `atmega168p` | `avr` | Nano / Pro Mini / Diecimila | 16 КБ | 1 КБ | 512 Б | Round-Trip + Dump/Flash |
| `atmega8` | `avr` | Arduino NG / старые платы | 8 КБ | 1 КБ | 512 Б | Round-Trip + Dump/Flash |
| `atmega32u4` | `avr` | Leonardo / Micro / Pro Micro | 32 КБ | 2,5 КБ | 1 КБ | Round-Trip + Dump/Flash |
| `atmega2560` | `avr` | Arduino Mega 2560 | 256 КБ | 8 КБ | 4 КБ | Round-Trip + Dump/Flash |
| `atmega1280` | `avr` | Arduino Mega 1280 | 128 КБ | 8 КБ | 4 КБ | Round-Trip + Dump/Flash |
| `atmega4809` | `avr` | Nano Every / Uno WiFi Rev2 (UPDI) | 48 КБ | 6 КБ | 256 Б | Round-Trip + Dump/Flash |
| `attiny85` | `avr` | ATtiny85 / Digispark | 8 КБ | 512 Б | 512 Б | Round-Trip + Dump/Flash |
| `stm32f103c8` | `arm` | STM32F103C8 (Cortex-M3 / Blue Pill) | 64 КБ | 20 КБ | — | Read-Only |
| `stm32f407vg` | `arm` | STM32F407VG (Cortex-M4F / Discovery) | 1 МБ | 192 КБ | — | Read-Only |
| `esp32c3` | `riscv` | ESP32-C3 (RV32IMC) | 4 МБ | 400 КБ | — | Read-Only |
| `tc1796_ecu` | `tricore` | Infineon TriCore TC1796 (MED17/EDC17) | 2 МБ | 192 КБ | 128 КБ | Read-Only |
| `mpc5554_ecu` | `ppc` | NXP MPC5554 (PowerPC e200z6 / MED9) | 2 МБ | 64 КБ | — | Read-Only |

---

## 2. Как начать работу

### Системные требования
- **Python 3.10+** (протестировано на Python 3.13)
- ОС: Windows 10/11 (x64), Linux (x64) или macOS
- **Git** в `PATH` — опционально, нужен для окна «Git проекта»

### Шаг 1. Клонирование и установка Python-зависимостей

```bash
git clone https://github.com/ergotism/MCU-reconstruction-IDE.git
cd MCU-reconstruction-IDE
python -m venv .venv
```

Активируйте окружение и установите базовые зависимости (`PySide6`, `pyserial`, `intelhex`, `pydantic`):

```powershell
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

```bash
# Linux / macOS
source .venv/bin/activate
pip install -r requirements.txt
```

### Шаг 2. Установка нативных инструментов (для AVR)
Для дампа, прошивки, bit-exact round-trip и компиляции C++ нужны `avr-gcc`, `avr-g++`, `avr-as`, `avr-ld`, `avr-objdump`, `avr-objcopy` и `avrdude`.

- **Windows:** проще всего установить **Arduino IDE** (с пакетом *Arduino AVR Boards*) — IDE автоматически найдёт утилиты в `Arduino15`, `PlatformIO`, `WinAVR` или `PATH`. Также путь можно указать вручную в **Настройки → Инструменты**.
- **Debian / Ubuntu:**
  ```bash
  sudo apt install gcc-avr binutils-avr avr-libc avrdude
  ```
- **Опционально `simavr`** (для поведенческой I/O-верификации): `sudo apt install simavr` или указать путь в Настройках.

### Шаг 3. Опциональная установка Rizin + `rz-ghidra` (декомпилятор в C)
`Rizin` и плагин `rz-ghidra` **не** входят в `requirements.txt` и не скачиваются автоматически при запуске. Чтобы установить официальную сборку с `github.com/rizinorg`:

```powershell
# Windows (скачает Cutter-v2.5.0-Windows-x86_64.zip, ~134 МБ, с rizin.exe и core_ghidra.dll)
# Linux x64 (скачает статическую сборку rizin-v0.9.1)
python tools/install_rizin.py
```

Доступные опции:
- `python tools/install_rizin.py --rizin-only` — только Rizin CLI на Windows (~12 МБ, без `rz-ghidra`).
- `python tools/install_rizin.py --check` — проверить наличие Rizin и плагина `core_ghidra`.
- `python tools/install_rizin.py --dest <папка>` — указать каталог установки.
- `python tools/install_rizin.py --no-save-config` — не записывать путь в `settings.json`.

То же самое можно сделать из GUI: **Настройки → Инструменты → «Скачать + rz-ghidra»**.

### Шаг 4. Опциональные Python-пакеты
- **AI (облачные и локальные LLM):** `pip install "litellm>=1.30.0"`
- **Capstone (in-process дизассемблер для ARM/RISC-V/PPC/TriCore/AVR):** `pip install "capstone>=5.0.0"`
- **Для ARM Cortex-M через `objdump`:** установите `arm-none-eabi-binutils` и при необходимости укажите каталог в Настройках.

### Шаг 5. Запуск приложения

```bash
python main.py
```

### Где хранятся настройки и локальные утилиты
Чтобы случайно не закоммитить API-ключи и бинарники в репозиторий, конфиг хранится в каталоге пользователя ОС:
- **Windows:** `%APPDATA%\MCUReconstructionIDE\settings.json`, утилиты — `%LOCALAPPDATA%\MCUReconstructionIDE\tools\`
- **Linux:** `~/.config/mcu-reconstruction-ide/settings.json` (права `0600`), утилиты — `~/.local/share/mcu-reconstruction-ide/tools/`
- **macOS:** `~/Library/Application Support/MCUReconstructionIDE/settings.json` и `.../tools/`

---

## 3. Как пользоваться

### Структура проекта на диске
По умолчанию проекты создаются в `workspace/<имя_проекта>/`:

```text
workspace/<project_name>/
├── project.json                        # Метаданные: MCU, board_id, F_CPU, SHA-256, статусы верификации
├── backup/                             # READ-ONLY (защищён от записи и исключён из Git!)
│   ├── original_raw_flash_dump.hex     # Оригинал Flash (.hex или .bin)
│   └── original_eeprom.hex             # Оригинал EEPROM (если считывался)
├── disasm/
│   ├── firmware.asm                    # Исходный собираемый ассемблер (не трогается overlay)
│   ├── firmware_reassembled.hex        # Результат обратной сборки для V1-верификации
│   └── analysis_db.json                # База анализа: слои, символы, комментарии, xrefs, закладки, история
└── reconstructed_src/
    └── reconstructed.cpp               # C/C++ скелет или восстановленный исходник
```

### Типовой рабочий процесс

1. **Создание проекта и получение прошивки**
   - Нажмите **«Новый проект»** (или **«Открыть проект»**).
   - Для чтения с платы нажмите **«Считать МК»**, выберите пресет платы (например, Arduino Nano New/Old Bootloader или Mega 2560), COM-порт, при необходимости скорость (`300..1000000`) и опции чтения EEPROM / сброса 1200 bps. Дамп сохранится в `backup/` с блокировкой Read-Only.
   - Для уже готового файла нажмите **«Открыть HEX/BIN»** и выберите профиль МК в выпадающем списке на панели инструментов.
   - Вкладки **«Строки»** и **«Hex / Энтропия»** слева сразу заполнятся; двойной клик по строке открывает её адрес в Hex-дампе.

2. **Дизассемблирование и V1-верификация**
   - Нажмите **«Дизассемблировать»**. В статусбаре справа отображается текущий `MCU`, бэкенд (`[RT]` — round-trip, `[RO]` — read-only) и режим `AI`.
   - На правой панели (**Аудит**) отобразится статус V1 (`EXACT MATCH 100.00%` для AVR или `READ-ONLY` для прочих архитектур).
   - После ручных правок в ASM можно нажать **«Пересобрать и сверить»**, чтобы убедиться, что образ остался побитово идентичным.

3. **Статический автоанализ (без AI) и ASM Overlay**
   - Нажмите **«Автоанализ (без AI)»** на панели инструментов (или в меню `Инструменты`).
   - По завершении автоматически включится режим **Overlay** (только чтение), а в блоке **«Сводка анализа и заметки»** появится отчёт (число SFR, переименованных функций, Xrefs, находок).
   - Управляйте отображением прямо над редактором ASM:
     - **«Компактный» / «Подробный»** — скрыть или показать второстепенные комментарии (`__zero_reg__`, стек, `LPM`, SRAM).
     - **«Подменять имена»** — визуально заменить адреса SFR/RAM и `sub_XXXX` в инструкциях (например, `sbi 0x05, 5` → `sbi PORTB, 5`). Исходный `firmware.asm` при этом не меняется.
     - **«Скрыть [AUTO]»** — временно убрать слой автоанализа, оставив только `user`/`imported`/`ai`.
   - Все правки отменяются одним шагом через **Правка → Отменить** (`Ctrl+Alt+Z`) или удаляются целиком через **Правка → Очистить [AUTO]-слой**.
   - На вкладке **«Символы»** доступны поиск, фильтр по слою (`user`, `imported`, `ai`, `auto`), кнопка подтверждения имени в слой `user` и переход по двойному клику. В **«Аудите»** двойной клик по находке также переносит к её адресу.
   - Кнопка **«Экспорт ASM»** сохраняет текущий overlay (если он включён) либо собираемый ASM с переименованными метками (`export_renamed_asm`).

4. **Декомпиляция, C-скелет и компиляция C++**
   - В редакторе ASM откройте ПКМ на функции → **«Декомпилировать в C (Rizin / rz-ghidra)»** — псевдо-C добавится в правый редактор.
   - Над редактором C++ нажмите **«C-скелет»**, чтобы сгенерировать компилируемую заготовку на основе `AnalysisDB` (обнаруженные `struct`, `PROGMEM`-таблицы с `#include <avr/pgmspace.h>`, прототипы функций, `ISR(...)`, глобальные переменные, `#include <avr/io.h>`).
   - **«Построить»** на вкладке «ASM-скелет» или «IR-скелет» (или `Инструменты` → «Построить ASM- и IR-скелеты») заполняет обе вкладки: функции, достижимые из reset и векторов, их регистры, память, периферию и циклы. Двойной клик ведёт к адресу в ASM.
   - **«C++ из IR»** на вкладке «IR-скелет» — статический перевод инструкция-в-инструкцию (регистры, флаги, стек и SRAM эмулируются). Переходы по таблицам `switch` и вызовы глобальных конструкторов разрешаются статически, в том числе на ATmega2560/1280 (`eijmp`, `elpm`, flash выше 64 КБ). Вызовы и переходы по указателю (`icall`/`ijmp`/`eicall`: виртуальные методы, `Serial`, `attachInterrupt`) идут через `switch` по адресам функций, которые встречаются в прошивке как данные; неизвестный адрес или вложенность больше 16 останавливают МК, нулевой указатель перезапускает программу. Прямая рекурсия, записи `WDTCSR`/`CLKPR`/`SPMCSR`, обращения вне SRAM и неподдерживаемые МК (в том числе ATmega4809) не переводятся: вместо кода показывается список причин. Такой C++ медленнее оригинала (в вычислениях — примерно в 5 раз, особенно в прерываниях) и в несколько раз больше, поэтому прошивка с несколькими килобайтами кода может не поместиться в Flash. Длительности, заданные счётом тактов, сохраняются только в простых циклах задержки: `pulseIn` возвращает значения примерно в 10 раз меньше, `SoftwareSerial` искажает данные, импульсы `Servo` удлиняются на десятки микросекунд. Совпадение поведения нужно проверять отдельно, например в SimulIDE.
   - **«Точный C++»** на той же вкладке (или `Инструменты` → «Сгенерировать точный C++ из IR») — не переписывает инструкции операторами, а сохраняет их как есть в одном asm-блоке: функции и переходы названы метками, таблицы векторов строит crt, данные записаны байтами. Поэтому байты и тайминг после сборки те же, что в прошивке; это проверяется сборкой в фоне (при расхождении код вставляется только с согласия и с пометкой «ВНИМАНИЕ»). Переходы, таблицы `switch` и копирование `.data` записаны метками; прочие числа, похожие на адреса, оставлены числами, а то, на что они могут указывать, закреплено `.org`. Замена инструкций без роста размера безопасна; если правка сдвигает закреплённые данные, сборка останавливается с `attempt to move .org backwards` — тогда новый код добавляют в конец блока и переходят на него `rjmp`/`jmp`. Загрузчик в конце flash в код не входит.
   - **Список пинов** добавляется в начало C++ после «C++ из IR», «C-скелета» и AI-реконструкции; для уже написанного кода — `Инструменты` → «Указать пины в C++» (нужен ASM, код не меняется, меняется только этот комментарий). Для каждого пина указаны режим, запись и чтение, адреса в коде и аппаратные функции (ШИМ, `analogRead`, UART, SPI, I2C, прерывания по пинам). Прошивка не запускается: проверяются все ветви кода, поэтому пин может использоваться лишь при некотором условии. Номер пина, который известен только во время работы (например, в прерывании библиотеки Servo), попадает в раздел «Не определено статически». Поддерживаются классические AVR с регистрами `PINx`/`DDRx`/`PORTx`; аппаратные функции разбираются для ATmega328P/328PB/168P и ATmega2560/1280. Если функция выбирается из таблицы по номеру, известному только во время работы, такой вызов не разрешается и тоже попадает в этот раздел. На большой прошивке анализ может идти десятки секунд (в фоне).
   - Нажмите **«Проверить синтаксис»** для быстрой проверки через `avr-g++ -fsyntax-only` (при ошибке курсор перейдёт на первую проблемную строку) и **«Собрать C++»** для получения `.hex`.

5. **Запись прошивки в МК**
   - Нажмите **«Прошить МК»**, выберите образ (собранный C++, пересобранный ASM или внешний файл).
   - Для бутлоадерных программаторов IDE заранее проверит, не затрагивает ли прошивка бутлоадер, и заблокирует опасную запись до запуска `avrdude`.

6. **Отдельное окно Git и встроенный Git-терминал**
   - Откройте окно кнопкой **«Git проекта»** или клавишами `Ctrl+Shift+G` (доступно и в режиме `offline`).
   - Инициализируйте репозиторий внутри проекта, делайте коммиты (авто-коммиты при сохранении/анализе включаются в Настройках), смотрите diff и откатывайте отдельные файлы.
   - Кнопка **«Терминал Git»** открывает встроенный терминал. Поддерживаются как `git status`, так и сокращённые команды (`status`, `log --oneline -20`, `diff`). Для защиты оригинала и системы **заблокированы**:
     - операторы оболочки (`&&`, `||`, `;`, `|`, `` ` ``, `$(`);
     - произвольные не-`git` команды (для них используйте кнопку внешнего терминала ОС);
     - флаги `-C`, `--git-dir`, `--work-tree`, `--exec-path`, `--upload-pack`, `--receive-pack`;
     - `git clean -x`, `git add -f` / `--force`, абсолютные пути и `..` в опасных подкомандах;
     - любые `add`/`rm`/`mv`/`checkout`/`restore`/`reset`/`clean` над `backup/`.

7. **Serial-терминал (UART)**
   - Используйте нижний док-виджет, выберите COM-порт и скорость (`300..1 000 000` бод, можно ввести нестандартную вручную).

8. **Опциональное подключение AI**
   - Откройте **Настройки → Анализ и AI**, выберите провайдера (`ollama`, `openai`, `anthropic` или `deepseek`), укажите модель и (для облачных) API-ключ.
   - Для строгой локальной работы включите **«Только локально» (`local_only`)** — любые запросы на внешние хосты будут отклонены.
   - Рекомендуется оставить включённой галочку **«Ревью перед применением»** — после завершения AI-агента откроется диалог «Было → Стало», где можно отметить нужные правки.

### Горячие клавиши

| Контекст | Комбинация | Действие |
|---|---|---|
| Глобально | `Ctrl+Shift+G` | Открыть окно **«Git проекта»** |
| Глобально | `Ctrl+Alt+Z` / `Ctrl+Alt+Y` | Отменить / повторить транзакцию в `AnalysisDB` |
| Редакторы ASM / C++ | `Ctrl+F` / `Ctrl+H` / `Esc` | Найти / Найти и заменить (в C++) / закрыть панель |
| Редакторы ASM / C++ | `Ctrl+G` | Перейти к строке, `0x`-адресу или метке/функции |
| Редакторы ASM / C++ | `Ctrl+/` | Закомментировать / раскомментировать строки (в режиме правки) |
| Редакторы ASM / C++ | `Ctrl+B` | Поставить / снять закладку (в ASM — по адресу, также клик по полю номеров строк) |
| Редакторы ASM / C++ | `Ctrl+Click` или `F12` | Перейти к определению символа под курсором |
| Редакторы ASM / C++ | `Ctrl+Колесо мыши` | Изменить размер шрифта |
| ASM (всегда) | `Alt+Left` / `Alt+Right` | Назад / вперёд по истории переходов |
| ASM (редактирование) | `Alt+N` / `Alt+;` | Переименовать символ / добавить EOL-комментарий |
| ASM (Overlay, Read-Only) | `N` *(или `т`)* | Переименовать функцию / переменную (слой `user`) |
| ASM (Overlay, Read-Only) | `X` *(или `ч`)* | Показать перекрёстные ссылки (`XrefsDialog`) |
| ASM (Overlay, Read-Only) | `P` *(или `з`)* | Подтвердить имя в слой `user` |
| ASM (Overlay, Read-Only) | `;` / `:` | Комментарий в конце строки / перед строкой |
| ASM (Overlay, Read-Only) | `Enter` | Перейти к символу/адресу под курсором |

### Автоматическая проверка на реальных платах
Скрипт `verify_real_boards.py` прогоняет 10 блоков проверок (связь, дамп, Read-Only бэкап, BinaryInspector, round-trip, блок `4b` статического автоанализа + C-скелет, компиляция и защита бутлоадера, AI-агент, Git, GUI smoke, опционально запись + откат):

```powershell
# Безопасная проверка (только чтение) для Arduino Nano и Mega 2560
python verify_real_boards.py --nano COM3 --mega COM4 --report board_report

# Полная проверка с записью тестового Blink и автоматическим откатом оригинала
python verify_real_boards.py --nano COM3 --mega COM4 --allow-flash --report board_report_rw

# Самопроверка без реальных плат (мок-режим)
python verify_real_boards.py --mock --allow-flash
```

---

## 4. Как вести разработку под приложение

### Структура репозитория

```text
MCU-reconstruction-IDE/
├── main.py                             # Точка входа GUI
├── requirements.txt                    # Зависимости Python + заметки по нативным утилитам
├── AGENTS.md                           # Правила для агента-разработчика
├── docs/ARCHITECTURE_STAGE3.md         # Архитектурные заметки (IR, бэкенды, агент)
├── verify_real_boards.py               # Комплексный тестер на реальных платах / --mock
├── tools/
│   └── install_rizin.py                # Безопасный установщик Rizin + rz-ghidra
├── core/
│   ├── config_manager.py               # ConfigManager (атомарное сохранение, пути ОС)
│   ├── project_manager.py              # Управление проектами и Read-Only backup/
│   ├── mcu_profiles.py                 # 14 профилей МК, векторы, 19 пресетов Arduino, baudrates
│   ├── hardware_manager.py             # Обёртка avrdude, 14 программаторов, защита бутлоадера
│   ├── toolchain_finder.py             # Автопоиск avr-*, avrdude, simavr
│   ├── hex_utils.py                    # Безопасный парсер Intel HEX / BIN
│   ├── binary_verifier.py              # Каноническое побитовое сравнение образов
│   ├── cpp_compiler.py                 # check_cpp_safety, check_syntax, compile_cpp
│   ├── behavioral_verifier.py          # I/O-сравнение трасс эмуляции
│   ├── git_tracker.py                  # Изолированный Git-трекер проекта
│   ├── i18n.py                         # Симметричные словари ru / en
│   ├── analysis/
│   │   ├── analysis_db.py              # AnalysisDB (слои, xrefs, bookmarks, Undo/Redo, overlay)
│   │   ├── avr_hardware_defs.py        # Карты SFR, битов, пинов, AVR_SRAM_BOUNDS, парсер io*.h
│   │   ├── static_analyzer.py          # StaticAnalysisPipeline (7 проходов в default_passes)
│   │   ├── dataflow.py                 # Внутрипроцедурный Data-Flow (константы, liveness) и AVR-GCC ABI
│   │   ├── deep_passes.py              # Проходы Stage 6B (DataFlowAndAbiPass, StructuresAndTablesPass)
│   │   ├── signatures.py               # Сигнатуры avr-libc / libgcc / Arduino Core + JSON
│   │   ├── symbol_importer.py          # Импорт .elf (ELF32/64) / .map / .sym в слой imported
│   │   ├── device_desc.py              # Безопасные парсеры ATDF (AVR) и CMSIS-SVD (ARM/RISC-V)
│   │   ├── firmware_diff.py            # Бинарный diff и «вычитание пустого скетча» Arduino
│   │   ├── c_skeleton.py               # Генератор оффлайн C/C++ скелета (типы, PROGMEM, прототипы)
│   │   ├── code_tools.py               # Qt-free навигация и оглавление ASM/C++
│   │   ├── ir_program.py               # IR: функции, векторы и записи инструкций из ASM
│   │   ├── avr_jump_tables.py          # Таблицы переходов AVR: switch и конструкторы
│   │   ├── ir_listing.py               # Тексты вкладок «ASM-скелет» и «IR-скелет»
│   │   ├── ir_cpp_emitter.py           # «C++ из IR» (отказ на непереводимом)
│   │   ├── ir_exact_emitter.py         # «Точный C++»: asm-блок с метками, проверка сборкой
│   │   ├── avr_code_pointers.py        # Адреса в коде и данных: указатели, копирование .data
│   │   ├── ir_cpp_runtime.py           # Вспомогательный код C++ (ALU, стек, память)
│   │   ├── pin_explorer.py             # Символьное исполнение AVR для поиска пинов
│   │   ├── pin_usage.py                # Список пинов и комментарий с ним для C++
│   │   ├── binary_inspector.py         # Строки, чтение байт, энтропия Шеннона
│   │   └── chunker.py                  # Разбиение листингов на чанки
│   ├── backends/
│   │   ├── base_backend.py             # Абстрактный BaseBackend
│   │   ├── registry.py                 # BackendRegistry и default_backend_registry
│   │   ├── avr_backend.py              # Round-trip бэкенд для AVR
│   │   └── {objdump,capstone,rizin,ghidra}_backend.py
│   ├── ai/
│   │   ├── ai_orchestrator.py          # Политика offline/local_only/HTTPS, вызовы LiteLLM
│   │   ├── firmware_agent.py           # Внутренний AI-агент FirmwareAgent
│   │   ├── tools.py                    # AgentToolRegistry и Pydantic-инструменты агента
│   │   └── prompts.py                  # Шаблоны промптов
│   ├── emulator/emulator_engine.py     # Обёртка simavr
│   └── terminal/serial_client.py       # UART-клиент (open_port / close_port)
├── gui/
│   ├── main_window.py                  # MainWindow (интерфейс и действия)
│   ├── pipeline_worker.py              # Фоновые задачи PipelineWorker
│   ├── worker_results.py               # Обработка результатов фоновых задач
│   ├── asm_view_mixin.py               # Навигация, overlay и закладки редактора ASM
│   ├── ir_tabs_mixin.py                # Вкладки скелетов и «C++ из IR»
│   ├── pin_list_mixin.py               # Список пинов в начале C++
│   ├── highlighters.py                 # AsmHighlighter, CppHighlighter
│   ├── theme_manager.py                # Темы и палитры редактора
│   └── widgets/                        # code_editor, ai_dock, git_window, git_widget,
│                                       # xrefs_dialog, firmware_diff_dialog, settings_dialog, ...
└── tests/                              # pytest-наборы (test_stage1..8, p0, p1) и test_full_audit.py
```

### Обязательные правила разработки и безопасности
Подробный список см. в [`AGENTS.md`](AGENTS.md). Основные требования:
1. **Не смешивать двух агентов:** внутренний AI-агент (`core/ai/`) работает только поверх `AnalysisDB` (слой `"ai"`) и не имеет доступа к `gui/`, `backup/`, ФС и `subprocess`.
2. **Без `shell=True`:** в `subprocess.run` и `QProcess` всегда передавать список аргументов, валидировать CLI-флаги и задавать `timeout`.
3. **Изоляция потоков (`QThread`):** при запуске `FirmwareAgent` или `StaticAnalysisPipeline` в фоне передавать копию `AnalysisDB.from_dict(db.to_dict())`, блокировать повторный запуск до завершения воркера и останавливать потоки в `closeEvent`.
4. **Безопасность HEX и файлов:** читать `.hex`/`.bin` через `core/hex_utils.py`, проверять имена проектов на path traversal, сохранять SHA-256 в нижнем регистре.
5. **Безопасность AI и GUI:** не подмешивать API-ключ одного провайдера в другой; сохранять проверки `offline`, `local_only` и запрет отправки ключа по открытому `http://` наружу; выводить текст LLM только через `setPlainText()` / `appendPlainText()`.
6. **Не перекрывать методы Qt:** в наследниках `QObject` не объявлять методы `connect`/`disconnect` (используйте `open_port`/`close_port`, как в `SerialClient`).
7. **Симметрия локализации:** добавляя ключ в `TRANSLATIONS["ru"]` (`core/i18n.py`), обязательно добавляйте его и в `TRANSLATIONS["en"]`.

### Запуск тестов

```bash
# Основной набор тестов (PySide6 в headless-режиме)
QT_QPA_PLATFORM=offscreen pytest -v tests/

# Статический AST-аудит, fuzzing HEX и GUI smoke
QT_QPA_PLATFORM=offscreen python tests/test_full_audit.py

# Комплексный мок-тест (Nano + Mega 2560)
QT_QPA_PLATFORM=offscreen python verify_real_boards.py --mock --allow-flash
```

*(Рекомендуется запускать `pytest` и `test_full_audit.py` отдельными процессами.)*

### Проверка симметрии i18n и синтаксиса

```bash
python -c "from core.i18n import TRANSLATIONS as T; r, e = set(T['ru']), set(T['en']); assert r == e, (r-e, e-r); print('OK:', len(r))"
```

---

## 5. Как добавлять новые микроконтроллеры

### Шаг 1. Добавьте профиль в `core/mcu_profiles.py`
1. При необходимости определите словарь таблицы векторов прерываний (по образцу `ATMEGA328P_VECTORS` — отображение адреса/номера вектора в имя).
2. Зарегистрируйте профиль в `MCU_PROFILES`.

**Пример нового AVR (с поддержкой Round-Trip и прошивки):**

```python
"attiny84": {
    "name": "ATtiny84 (AVR 8-bit)",
    "category": "avr",
    "architecture": "avr",
    "avr_arch": "avr25",
    "ld_emulation": "avr25",
    "gcc_mcu": "attiny84",
    "avrdude_part": "t84",
    "endianness": "little",
    "word_size": 8,
    "address_bits": 16,
    "default_base_addr": 0,
    "f_cpu": 8_000_000,
    "flash_size": 8192,
    "sram_size": 512,
    "eeprom_size": 512,
    "bootloader_size": 0,
    "has_efuse": True,
    "fuse_names": ["lfuse", "hfuse", "efuse"],
    "default_programmer": "usbasp",
    "default_baudrate": 19200,
    "signature": [0x1E, 0x93, 0x0C],
    "vectors": ATTINY84_VECTORS,
    "lock_bit_parser": parse_avr_lock_bits,
    "preferred_backends": ["avr", "capstone", "rizin", "ghidra"],
    "supports_round_trip": True,
    "rizin_arch": ("avr", 16),
    "ghidra_lang": "avr8:LE:16:default",
    "memory_map": [
        {"name": "flash", "start": 0x0000, "end": 0x2000, "kind": "flash"},
        {"name": "sram", "start": 0x0060, "end": 0x0260, "kind": "ram"},
    ],
},
```

**Пример нового не-AVR (Read-Only):** опирайтесь на `stm32f103c8` — задайте `architecture`, `default_base_addr`, `objdump_prefixes`, `objdump_arch`, `objdump_extra_args`, `capstone_spec`, `rizin_arch`, `ghidra_lang`, `preferred_backends` и `supports_round_trip: False`.

### Шаг 2. Добавьте пресет платы (опционально)
Если это популярная отладочная плата Arduino/AVR, добавьте запись в `ARDUINO_BOARD_PRESETS` в `core/mcu_profiles.py`:

```python
"attiny84_8mhz": {
    "name": "ATtiny84 (8 MHz, ISP)",
    "mcu": "attiny84",
    "f_cpu": 8_000_000,
    "programmer": "usbasp",
    "baudrate": 19200,
    "bootloader_size": 0,
    "touch_1200_bps": False,
    "disable_auto_erase": False,
},
```

### Шаг 3. Для AVR — добавьте карты SFR и SRAM в `core/analysis/avr_hardware_defs.py`
Чтобы статический автоанализ расшифровывал регистры и отличал SRAM-переменные от ext I/O:
1. Добавьте `(sram_start, sram_size)` в `AVR_SRAM_BOUNDS`.
2. Укажите имя заголовочного файла `avr-libc` в `_MCU_IO_HEADER` (например, `"attiny84": "iotn84.h"`).
3. Напишите функцию `_build_tn84_maps() -> Tuple[Dict[int, RegisterInfo], Dict[int, RegisterInfo]]` (можно переиспользовать `_port_triplet`, `_add_usart`, `_add_timer16`).
4. Подключите ветку `elif mcu == "attiny84":` в `get_hardware_defs()` (для AVRxt вроде `atmega4809` используйте `offset = 0x00`, для классических AVR — `offset = 0x20`).
5. При необходимости добавьте распиновку в `_PINMAP_*` и обновите `_select_pinmap()`.

### Шаг 4. Если нужен новый программатор
Добавьте пару `(id, описание)` в `AVR_PROGRAMMERS` в `core/hardware_manager.py`, а при необходимости — в `BOOTLOADER_PROGRAMMERS`, `UPDI_PROGRAMMERS` или `USB_PROGRAMMERS`.

### Шаг 5. Добавьте тест
Добавьте проверку нового профиля в `tests/` (валидность `get_mcu_profile`, `get_hardware_defs`, `AVR_SRAM_BOUNDS`, `HardwareDefs.to_register_maps()`).

---

## 6. Как добавлять новые инструменты анализа

### 6.1. Новый проход статического анализа (`AnalysisPass`)
Откройте `core/analysis/static_analyzer.py`, унаследуйтесь от `AnalysisPass` и добавьте проход в `default_passes()` (или передайте свой список в `StaticAnalysisPipeline(passes=[...])`).

```python
from core.analysis.static_analyzer import AnalysisContext, AnalysisPass


class EepromUsagePass(AnalysisPass):
    name = "eeprom_usage"

    def run(self, ctx: AnalysisContext) -> None:
        for ins in ctx.instructions:
            ctx.check_cancelled()
            # Например, ищем инструкции записи в регистр EECR (0x1F на ATmega328P)
            if ins.mnemonic in ("out", "sbi") and ins.operands:
                try:
                    io_addr = int(ins.operands[0], 0)
                except ValueError:
                    continue
                reg_info = ctx.hw_defs.lookup_io(io_addr)
                if reg_info and reg_info.name == "EECR":
                    ctx.add_comment(
                        ins.addr_hex,
                        "Обращение к регистру управления EEPROM (EECR)",
                        kind="eol",
                        verbosity="compact",
                    )
                    ctx.pending_findings.append((
                        ins.addr_hex,
                        "INFO",
                        "eeprom_access",
                        f"В {ins.func_name} обнаружено обращение к EECR.",
                    ))
```

Проход не обязан вручную управлять транзакциями: `StaticAnalysisPipeline.run()` сам фиксирует `ctx.comments`, `ctx.pending_func_names`, `ctx.pending_func_summaries`, `ctx.pending_symbols`, `ctx.pending_findings` и `ctx.xrefs` в слой `"auto"` внутри одной `Undo`-транзакции.

### 6.2. Новый дизассемблерный бэкенд (`BaseBackend`)
1. Создайте модуль `core/backends/my_backend.py`, унаследовав класс от `BaseBackend` (`core/backends/base_backend.py`):

```python
from pathlib import Path
from typing import Any, List, Optional, Union
from core.backends.base_backend import BaseBackend


class MyBackend(BaseBackend):
    backend_id = "my_backend"
    display_name = "My Disassembler (Read-Only)"
    supported_architectures = ("arm", "riscv")
    supports_assembly = False
    supports_decompile = False

    def check_tools(self, mcu_type: Optional[str] = None) -> tuple[bool, list[str]]:
        ...

    def disassemble(
        self,
        input_firmware: Union[str, Path],
        output_asm: Optional[Union[str, Path]] = None,
        mcu_type: str = "stm32f103c8",
    ) -> dict[str, Any]:
        # Возвращайте asm_text (с комментариями `; 0xXXXX` в строках инструкций),
        # functions, entry_points, segments
        ...

    def assemble(
        self,
        asm_path: Union[str, Path],
        output_path: Union[str, Path],
        mcu_type: str = "stm32f103c8",
        segments: Optional[List[dict]] = None,
    ) -> dict[str, Any]:
        return {"success": False, "error": "Read-only backend"}

    def round_trip_verify(
        self,
        original_firmware: Union[str, Path],
        asm_output: Union[str, Path],
        reassembled_output: Union[str, Path],
        mcu_type: str = "stm32f103c8",
    ) -> dict[str, Any]:
        ...
```

2. Зарегистрируйте фабрику в `build_default_backend_registry()` (`core/backends/registry.py`):
   ```python
   reg.register("my_backend", lambda toolchain=None, extra_paths=None: MyBackend())
   ```
3. Добавьте `"my_backend"` в `preferred_backends` нужных профилей (`core/mcu_profiles.py`) и в список бэкендов `SettingsDialog` (`gui/widgets/settings_dialog.py`).

### 6.3. Новый инструмент внутреннего AI-агента (`AgentTool`)
В `core/ai/tools.py`:
1. Опишите Pydantic-модель аргументов с `model_config = ConfigDict(extra="forbid")`.
2. Напишите обработчик `def _tool_my_check(ctx: AgentContext, args: MyCheckArgs) -> Dict[str, Any]`.
   - Если инструмент изменяет `ctx.db`, ставьте `is_write=True` и передавайте **строго** `layer="ai"` (и `author=ctx.author`).
   - Если `ctx.read_only` включён, `AgentToolRegistry.execute()` автоматически отклонит write-инструменты.
3. Зарегистрируйте `AgentTool(name=..., description=..., args_model=..., handler=..., is_write=...)` внутри `build_default_registry()`.

### 6.4. Внешняя нативная утилита
Следуйте образцу `tools/install_rizin.py`:
- ограничьте скачивание явным HTTPS-префиксом официального источника;
- проверяйте пути при распаковке архивов (защита от ZIP/TAR-slip);
- сохраняйте бинарники в `get_default_tools_dir() / "<tool>"` (или в `tools/<tool>/`, добавив путь в `.gitignore`);
- запускайте загрузку из `SettingsDialog` в отдельном `QThread` с отменой и подтверждением при `local_only=True`.

---

## 7. Чего ещё нет и что нужно доработать

### Известные ограничения текущей версии (Stage 6D)

- Полная декомпиляция `pdg` и пакетный импорт Rizin (`aflj`/`afvj`/`axj`/`agfj`) требуют установленного бинарника `rizin` и плагина `rz-ghidra` (скачивается через **Настройки → Инструменты** или `python tools/install_rizin.py`); без них IDE работает полностью офлайн на `avr-objdump` / `objdump` / `capstone` и строит Call Graph / CFG напрямую из ASM.
- **Не-AVR архитектуры работают только в режиме Read-Only:** обратная сборка, побитовый round-trip, дамп/прошивка и встроенные карты SFR реализованы только для AVR. При этом для ARM Cortex-M и RISC-V теперь можно загружать официальные **CMSIS-SVD** файлы для расшифровки 32-битных MMIO-регистров (через `Инструменты → Загрузить описание МК (ATDF/SVD)...`).
- **Нет автоматического скачивания Rizin / `rz-ghidra`:** на Windows (~134 МБ) и Linux утилита ставится отдельной командой `python tools/install_rizin.py` или кнопкой в Настройках.
- **Data-Flow анализ и сигнатуры по умолчанию ориентированы на AVR:** для не-AVR пользователь может подключить свои сигнатуры (`.json`) и SVD-описания.
- **Поведенческая верификация (V2)** зависит от внешнего `simavr` (под Windows часто требует сборки из исходников или WSL).
- **Data-Flow анализ работает внутрипроцедурно:** сложные межпроцедурные преобразования указателей, неконстантные вызовы `icall` и функции длиной более 4000 инструкций (где включается быстрый линейный режим) анализируются консервативно.
- **Окно Xrefs открывается по запросу (`X` / ПКМ):** постоянной вкладки Xrefs или визуального графа вызовов (Call Graph) пока нет.
- **Нет `LICENSE` файла** в корне репозитория (следует выбрать и добавить лицензию; учитывайте, что опционально скачиваемый `rz-ghidra` распространяется под LGPLv3).
- **Интеграция с `RizinBackend` пока частичная:** реализован поиск, проверка версии/плагина и декомпиляция `pdg`; полный импорт функций/переменных/ссылок (`aflj`/`afvj`/`axj`) ещё впереди.


### SimulIDE 1.1.0-SR2 (внешняя схема)

В настройках укажите `simulide.exe` (`bin/simulide.exe`) и **свою** схему
`.sim1` / `.simu` с MCU и подключённым LED. Если путь к схеме не задан,
IDE ищет сохранённые схемы внутри каталога проекта (не сканируя весь диск).
Выбор схемы и MCU хранится **для каждого проекта** в
`verification/simulide/selection.json`; схему можно заменить через
«Инструменты → Выбрать другую схему SimulIDE…». Если схемы в проекте нет,
используется путь из настроек; при его отсутствии можно выбрать
**демонстрационный пример** рядом с установленным SimulIDE либо свой файл.
Пример — не реконструкция схемы вашей реальной платы.
В меню «Инструменты» можно просмотреть **конфигурацию схемы** (версию,
параметры симуляции, компоненты, MCU/частоту/флаги/прошивку, явные соединения
контактов, подсказки по LED/пробникам). Полный статический отчёт сохраняется
в `verification/simulide/circuit_inventory.json`. Для Arduino-плат в формате
SR2 учитываются вложенные `<mainCompProps>` у компонента `Subcircuit`.
Можно открыть выбранный HEX или подготовить копии схемы
(исходный, `reasm.hex` при наличии и собранный из C++ HEX) в
`verification/simulide/<идентификатор запуска>/`. Исходная схема
не меняется; выбранный MCU проверяется по имени, в копии указывается абсолютный
путь `Program` и `Auto_Load=true` (для `.sim1`). Относительные пути `Program`
других MCU при наличии файлов тоже переводятся в абсолютные. `manifest.json`
содержит SHA-256 входных файлов, хеш содержимого Flash (независимо от формата
Intel HEX) и результат **только статического** сравнения образов. Каждая операция
создаёт отдельный каталог и не перезаписывает открытую схему. Запускайте схему через IDE либо откройте
созданные файлы в SimulIDE вручную и нажмите Play. Программа не утверждает,
что прошивка была успешно загружена или что симуляция работает: проверьте это
в окне SimulIDE. При необходимости загрузите прошивку правой кнопкой на MCU.

Если схема содержит относительные пути к внешним ресурсам (скрипты, другие прошивки),
после копирования в `verification/simulide/` их может понадобиться перенастроить
в SimulIDE; исходный файл схемы остаётся неизменным.

По одному только HEX нельзя восстановить реальную электрическую схему:
прошивка не содержит номиналов, проводников и расположения компонентов.
IDE анализирует лишь уже сохранённый файл схемы; контакты и подсказки берутся
из его явно записанных соединений и не являются измерениями во время запуска.

В SR2 нет совместимого с PICSimLab TCP remote-control (`info`, `pinsl`, `set`,
`get`, `sync`). Автоматическое сравнение I/O и управление входами **не
поддерживаются**: сравнивайте схемы вручную при одинаковых частоте MCU,
EEPROM, сигналах на входах и времени наблюдения; для осциллограмм используйте
пробник/осциллограф SimulIDE. Для blink проверьте PB5/D13, настройки Frequency,
Auto_Load, watchdog, наличие подключения LED и время *симуляции*; серия быстрых
миганий сама по себе не доказывает дефект реконструкции. Логи `Firmware
successfully loaded` / `Simulation Running` подтверждают лишь загрузку и запуск.
Сравнение на реальной плате и статический round-trip HEX — отдельные проверки.

Для автоматического сравнения двух HEX в IDE используется **отдельная
управляемая сборка** SimulIDE: изолированные прогоны, входы, VCD/UART и
проверка SHA-256. Сценарий схемы сохраняется в
`verification/simulide/auto_scenario.json`. ASCII-команды для отдельного I/O-теста
можно набрать в существующем терминале кнопкой «В I/O-тест» (не отправляет
в физический COM): после наблюдаемых RXEN0 и явно указанного startup-маркера
они подаются в обе прошивки по одному расписанию; отсутствие маркера
блокирует функциональный прогон. В этом режиме сравнивается и время каждого
совпавшего UART TX-байта по допуску сценария. Маркер не доказывает готовность
всех функций.
«Управляемая сборка» **не должна указывать на штатную SimulIDE 1.1.0-SR2**:
готовый runner пока не поставляется. Без совместимой сборки команда
«Автотест I/O» сообщает о недоступности и не выдаёт PASS.
Спецификация: [docs/SIMULIDE_AUTOMATION.md](docs/SIMULIDE_AUTOMATION.md).

Для сравнения **произвольного числа цифровых каналов** из любой сохранённой
схемы SimulIDE предусмотрено «Инструменты → Сравнить каналы SimulIDE (VCD)…».
Подключите в SimulIDE Logic Analyzer к интересующим цепям схемы, запишите VCD
для двух HEX с одинаковыми входами, конфигурацией MCU и временем наблюдения.
Каналы сопоставляются по имени (не по фиксированному D13/PB5), фронты сравниваются
по времени; лишние/несопоставленные/постоянные/неопределённые каналы помечаются
в отчёте. Отчёт: `verification/simulide/vcd_comparison.json`. Штатный SimulIDE
умеет экспортировать VCD и экспортировать при паузе анализатора, но текущая IDE
не может независимо подтвердить источник VCD, управление входами или запуск
симуляции без API; это **автоматический анализ захваченных данных**, а не
полностью автоматический запуск тестов. Аналоговые значения, протоколы,
неподдерживаемые в SimulIDE MCU и невидимые сигналы требуют отдельных адаптеров.

Для количественной проверки одного канала также предусмотрено «Инструменты → Сравнить
цифровые трассы (CSV)…». Это **оффлайн**-сравнение двух отдельно полученных
записей одного пина (например, PB5/D13). Оно не делает вид, что SR2 умеет
экспортировать CSV автоматически: при отсутствии экспорта можно вручную записать
время и уровень каждого перехода. CSV в UTF-8: заголовок `time_s,level`, затем
`0,0`, `0.5,1`, `1.0,0` и т. д. Время в секундах; начните оба захвата от
одинакового события сброса, сделайте одинаковой длительность наблюдения и
укажите допуск для фронтов в миллисекундах. Повторные одинаковые уровни
считаются отсчётами без фронтов. Результат и хеши исходных CSV сохраняются в
`verification/simulide/digital_trace_report.json`; отсутствие фронтов помечается
как неопределённый результат. Даже совпадение трасс не доказывает эквивалентности
прошивок и не подтверждает происхождение записей.
