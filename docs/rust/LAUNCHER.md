# Лаунчер AVScan (avscan-launcher)

Статус: реализован как отдельный крейт `rust/launcher`. Rust-часть проверяется CI; на реальной Windows-машине вручную не проверялся (кроме дымового запуска в CI, см. ниже).

## Что делает
Портативная папка AVScan запускается двойным щелчком по `avscan-launcher.exe`:
1. находит `bin/` и `manifests/` рядом с собой и проверяет комплектность;
2. берёт токен из `%APPDATA%\AVScan\token` или создаёт новый (48 hex-символов, источник случайности: ОС через `RandomState`);
3. выбирает порт (первый свободный с 8787, либо `--port`);
4. пишет `orchestrator.json` с абсолютными путями для всех модулей пакета (заново при каждом запуске);
5. запускает `orchestrator.exe serve`, токен передаёт переменной окружения `AVSCAN_TOKEN`, журнал пишет в `orchestrator.log`;
6. ждёт ответа `GET /health`, копирует токен в буфер обмена (`clip`) и открывает браузер на `/ui`.

Если на порту 8787 уже отвечает оркестратор, лаунчер новый не запускает: он копирует токен и открывает панель.

## Модули
Список модулей задан в таблице `MODULES` в `rust/launcher/src/lib.rs`. Там указаны имя манифеста, имя exe, шаблон конфига (`@ROOTS@` — разрешённые папки) и признак «необязательный».

| Модуль | Файл | Обязателен | Данные конфига |
|---|---|---|---|
| `log_hunter` | `bin/log-hunter.exe`, `manifests/log_hunter.json` | да | `command_roots` |
| `vuln_scanner` | `bin/vuln-scanner.exe`, `manifests/vuln_scanner.json` | да | `command_roots` |
| `antivirus` (C++) | `bin/avscan-module.exe`, `manifests/antivirus.json` | нет | `command_roots` |
| `proc_scanner` (C++) | `bin/proc-scanner.exe`, `manifests/proc_scanner.json` | нет | пустой объект (путей не нужно) |

Необязательный модуль включается в конфиг только если есть оба его файла. Так старая папка без C++ частей продолжает работать. Ключ `--check` печатает список включённых модулей (`modules:`) и пропущенных.

## Безопасность
- Токен не попадает ни в командную строку, ни в адрес страницы, ни в консоль: оркестратор получает его из окружения, пользователь вставляет его из буфера обмена. Минус: буфер обмена может храниться в истории Windows (Win+V). Ключ `--no-clipboard` отключает копирование; тогда токен берут из файла.
- Разрешённые для чтения папки (`command_roots`) по умолчанию: `AVScan-Scan` в профиле. Свои: `--root` (повторяемый ключ) или `AVSCAN_ROOTS`. Модуль `proc_scanner` путей не принимает: он только читает данные о работающих процессах и автозагрузке.
- Файл токена лежит в профиле пользователя; права на него наследуются от `%APPDATA%`.

## Состав папки
```
AVScan/
  avscan-app.exe
  avscan-launcher.exe
  bin/orchestrator.exe, log-hunter.exe, vuln-scanner.exe,
      avscan-module.exe, proc-scanner.exe, avscan_capi.dll, DLL vcpkg
  manifests/log_hunter.json, vuln_scanner.json, antivirus.json, proc_scanner.json
  db/signatures.db
  README.txt
```
База `db/signatures.db` лежит в корне папки: C++ модули ищут её рядом с собой и в родительской папке (`bin/..`). `net_analyzer` в комплект не входит: его манифест черновой и требует прав `admin`, а живого захвата трафика нет.

## Сборка
В CI (`.github/workflows/rust-launcher.yml`) три задачи:
- `checks`: `fmt`, `clippy` и тесты лаунчера на Linux;
- `cpp`: на Windows собираются `avscan-module.exe`, `proc-scanner.exe` и `avscan_capi.dll` (MSVC и vcpkg, тот же пресет `windows-vcpkg`, что и в `ci.yml`), артефакт `cpp-modules`;
- `package`: сборка Rust-части, упаковка папки `AVScan` в ZIP и проверка его распакованной копии. По тегу `v*` `ci.yml` вызывает этот workflow и публикует ZIP вместе с остальными файлами и контрольными суммами.

Дымовой тест запускает оба EXE из распакованного ZIP, проверяет четыре модуля, отказ API без токена, чистый результат `scan.file` и результат `system.audit`. Для нативного окна он также проверяет событие находки после `scan.full` и завершение дочерних процессов после закрытия окна. Ручные сценарии описаны в [приёмке релиза](../WINDOWS_RELEASE.md).

Вручную из исходников из корня репозитория:
```powershell
cargo build --release --manifest-path rust/Cargo.toml -p avscan-orchestrator -p log-hunter -p vuln-scanner
cargo build --release --manifest-path rust/launcher/Cargo.toml
cmake --preset windows-vcpkg
cmake --build build/windows --config Release --target avscan_module proc_scanner avscan_capi
```
Затем разложите файлы по схеме выше (манифесты берутся из `rust/modules/*/module.json`).

## Ограничения
- Консольное приложение, значка в трее нет. Сообщения в консоли на английском, чтобы не зависеть от кодировки консоли Windows.
- Остановка: Ctrl+C или закрытие окна. Оркестратор получает тот же сигнал и завершается сам.
- Режима «собрать из исходников» нет: собирает CI.
- Подписи кода нет, поэтому SmartScreen может предупредить о неизвестном издателе.
- C++ модули на реальной машине под оркестратором вручную не проверялись; их запуск проверяет только дымовой тест CI.
