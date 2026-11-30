# C++ модули для Rust-оркестратора

Статус: PR 1. Готово: `libs/modkit` и модуль `avscan-module` (команда `scan.file`). Не проверялось на реальной Windows-машине; CI собирает модуль и запускает `modkit_tests`.

## libs/modkit
Заголовочная библиотека (`modkit.hpp`) поверх `libs/host/protocol.hpp` и `json.hpp`. Она ведёт протокол оркестратора по stdin/stdout: `hello`, `hello_ack`, `start`, `started`, `ping`, `pong`, `command`, `command_result`, `stop`, `stopped`.

- Команда обрабатывается в рабочем потоке (по умолчанию до 2 одновременно, `config.threads` от 1 до 4), поэтому `ping` отвечается во время анализа. Лишняя команда получает `ok: false` и текст `too many scans are running`.
- `Runtime::event`, `log` и `error` потокобезопасны.
- `resolvePath`, `insideRoots`, `parseRoots`: модуль читает файлы только внутри `config.command_roots`. Пути должны быть абсолютными, симлинки и `..` разворачиваются до проверки. Без `command_roots` запрещено всё.
- В stdout пишутся только кадры протокола; всё остальное идёт в `log` или stderr.

## avscan-module
Цель CMake `avscan_module` (файл `avscan-module`), собирается при `AV_HOST=ON` и `AV_CAPI=ON`. Манифест для оркестратора: `rust/modules/antivirus/module.json` (черновик `modules/antivirus/module.json` не менялся).

- `scan.file` с аргументом `paths`: файлы и папки (рекурсивно, без симлинков, не больше 20000 файлов).
- События: `antivirus.scan` на каждый файл (`path`, `status`, `score`, `sha256`, `partial`, `detections`), `antivirus.threat` для `infected` (`severity: critical`) и `suspicious` (`severity: medium`) с полями `rule` и `message`. Поэтому находки сразу видны в таблице панели.
- Конфиг: `db` (путь к `signatures.db`; относительный ищется рядом с модулем, в родительской папке и в текущей), `threads`, `command_roots`.
- Рядом с `avscan-module.exe` должны лежать `avscan_capi.dll` и DLL vcpkg (zlib, libarchive и др.).

## Не сделано
- `scan.buffer` и `monitor.directory`.
- Включение в папку `AVScan` и в конфиг лаунчера (PR 3).
- Тест лимита рабочих потоков.
