# AVScan Engineering

Учебный Windows-сканер с ядром C++20 и оркестратором на Rust. Демонстрационная база сигнатур предназначена для изучения проекта. Используйте штатную защиту Windows.

## Быстрый старт на Windows x64

1. Скачайте `AVScan-Windows-x64-v1.0.1.zip` со [страницы релиза v1.0.1](https://github.com/Nikiiita2007/avscan-engineering/releases/tag/v1.0.1) и распакуйте всю папку `AVScan`.
2. Откройте `avscan-app.exe` и подтвердите запрос UAC. Проверьте запуск на вкладке «Модули».
3. Поместите безвредный файл в папку `AVScan-Scan` в профиле пользователя. Выберите область «Выбранные файлы и папки», перетащите файл в окно или введите полный путь, затем нажмите «Проверить выбранное». Итог проверки можно открыть во вкладке «История» и экспортировать в JSON.

Если окно не открывается, `avscan-launcher.exe` из того же ZIP открывает веб-панель. Состав комплекта, права и варианты запуска описаны в [руководстве по лаунчеру](docs/rust/LAUNCHER.md).

| Файл релиза | Что скачать для вашей задачи |
|---|---|
| `AVScan-Windows-x64-v1.0.1.zip` | Портативное приложение с восемью модулями и сценарием проверки |
| `AVScan-Offline-Source-Windows-x64-v1.0.1.zip` | Исходники и подготовленные зависимости для сборки на Windows без интернета |
| `AVScan-University-Guide-v1.0.1.pdf` | Учебное руководство и сценарий демонстрации |
| `SHA256SUMS.txt` | Контрольные суммы файлов выпуска |

Начните с [учебного руководства](docs/UNIVERSITY_GUIDE.md). Для работы с исходниками используйте [инструкцию по офлайн-сборке](docs/rust/OFFLINE_WINDOWS.md). Условия распространения приведены в [LICENSE](LICENSE) и [уведомлениях сторонних библиотек](THIRD_PARTY_NOTICES.md).

## Что в репозитории

| Часть | Где | Статус |
|---|---|---|
| Оркестратор, локальный API и веб-панель | `rust/crates/orchestrator` | входят в портативный комплект |
| Нативное окно и лаунчер | `rust/app`, `rust/launcher` | входят в портативный комплект |
| Ядро сканирования | `libs/core` | собирается и тестируется в CI |
| Монитор (каталоги, ETW, служба) | `libs/monitor`, `avmonitor.exe` | CI проверяет сборку и smoke-тест; полная приёмка на Windows не проведена |
| Карантин (зашифрованные улики) | `libs/quarantine`, `avquarantine.exe` | собирается и тестируется |
| GUI (ручной скан одного файла) | `libs/gui`, `avgui.exe` | собирается; ручная проверка не проведена |
| C API | `libs/capi`, `avscan_capi.dll`, [docs/CAPI.md](docs/CAPI.md) | собирается и тестируется |
| Конфиг монитора и события JSON Lines | [docs/CONFIG.md](docs/CONFIG.md) | собирается и тестируется |
| C++-хост и именованные каналы Windows | `libs/host`, `avhost` | сборка и тесты. Цепочка через именованные каналы требует ручной приёмки |

Разработка и тесты Rust описаны в [rust/README.md](rust/README.md). Пошаговая [сборка Windows](docs/WINDOWS.md) и [приёмка релиза](docs/WINDOWS_RELEASE.md) описывают проверку комплекта.

Контроль целостности, сбор журналов Windows и пробное восстановление копий описаны в [руководстве по модулям](docs/rust/MAINTENANCE_MODULES.md).

## Сборка на Windows

Проверено: MSVC, Visual Studio 2026 / 2022. Нужны Visual Studio с нагрузкой «Разработка классических приложений на C++» (MSVC, Windows SDK, CMake), Git и [vcpkg](https://github.com/microsoft/vcpkg).

```powershell
git clone https://github.com/microsoft/vcpkg C:\tools\vcpkg
C:\tools\vcpkg\bootstrap-vcpkg.bat

mkdir C:\dev -Force
cd C:\dev
git clone https://github.com/Nikiiita2007/avscan-engineering
cd C:\dev\avscan-engineering
$env:VCPKG_ROOT = "C:\tools\vcpkg"
cmake --preset windows-vcpkg
cmake --build build/windows --config Release
ctest --test-dir build/windows -C Release --output-on-failure
```

Клонируйте в обычную папку (например, `C:\dev`), а не в `C:\Windows\System32`. Запускайте в Developer PowerShell (x64) или в обычном PowerShell, где доступны `cmake` и `cl`.

Если репозиторий уже склонирован, обновите его перед сборкой: `git pull origin master`. Иначе вы соберёте старый код.

Первая сборка собирает зависимости vcpkg (zlib, libarchive, tl-expected). Версии закреплены через `builtin-baseline` в `vcpkg.json`; при обновлении baseline пересоберите и проверьте тесты.

### Что должно получиться

В `build\windows\Release`: `avscan.exe`, `avmonitor.exe`, `avquarantine.exe`, `avgui.exe`, `avscan_capi.dll`, `capi_test.exe`, `quality_tests.exe`, `config_events_tests.exe`, `host_tests.exe`. База `db\signatures.db` копируется рядом с `avscan`, `avmonitor` и `avgui`.

`ctest` должен показать 9 тестов и «100% tests passed» с настройками пресета по умолчанию. Список тестов есть в [инструкции для Windows](docs/WINDOWS.md#3-собрать-и-проверить).

## Запуск

```powershell
cd C:\dev\avscan-engineering\build\windows\Release
.\avscan.exe --selftest
.\avscan.exe --no-cache -v "C:\Samples\file.exe"
.\avscan.exe --no-cache --json -r "C:\Samples" > report.json
.\avgui.exe
```

Монитор можно запускать из командной строки или с файлом конфигурации:

```powershell
.\avmonitor.exe --config C:\AVScan\avmonitor.conf
.\avmonitor.exe --watch "D:\Incoming" --events jsonl
```

Формат конфига и событий: [docs/CONFIG.md](docs/CONFIG.md). ETW, `--block-exec` и `--install-service` требуют повышенных прав. Монитор и службу без необходимости не запускайте: Windows-ветки не проходили полной приёмки (MANUAL.md, раздел 10).

## Хост модулей

Ядро C++-хоста лежит в `libs/host`. Консольный `avhost` управляет модулями [через именованные каналы Windows](docs/PIPES.md). В портативном комплекте Rust-оркестратор напрямую запускает модули и общается с ними через stdin/stdout.

Отключить можно опцией `-DAV_HOST=OFF`.

## Тесты и антивирус системы

Тестовая строка EICAR больше не хранится в репозитории: тест собирает её в памяти (в том числе ZIP), поэтому антивирус Windows не удаляет файлы корпуса и тесты не зависят от его настроек. Скрипт `scripts/make_corpus.py` создаёт остальные файлы корпуса.

## CI

- Linux: сборка, ASan/UBSan, libFuzzer.
- Windows (MinGW + Wine): кросс-сборка и smoke-тесты, MSI.
- Windows (MSVC + vcpkg): нативная сборка и тесты, кэш бинарных пакетов vcpkg.
- Релиз по тегу `v*` публикует портативный ZIP, архивы MSVC и MinGW, MSI и общий `SHA256SUMS.txt` после успешных сборок и проверок.
