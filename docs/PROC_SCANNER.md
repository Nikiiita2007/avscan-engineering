# Сканер процессов и автозагрузки (proc_scanner)

Статус: PR 2. Только Windows и только сборка MSVC (`MSVC AND AV_CAPI`). Правила в `libs/procscan/procscan.hpp` не зависят от системы и тестируются везде (`procscan_tests`). Сам модуль на реальной машине не проверялся.

## Что делает
Модуль только читает: процессы не завершает, записи автозагрузки не удаляет и не меняет. Аргументов с путями у команд нет, поэтому `command_roots` не нужен: модуль смотрит только на исполняемые файлы работающих процессов и записей автозагрузки.

| Команда | Что проверяет |
|---|---|
| `proc.scan` | Работающие процессы: путь к exe, существование файла, правила имён и папок, сигнатуры |
| `autorun.scan` | Ключи Run и RunOnce (HKLM, HKCU, Wow6432Node) и папки Startup (пользователя и общая, ярлыки .lnk разворачиваются) |
| `system.audit` | Обе проверки сразу |

Необязательный аргумент `signatures: false` отключает проверку сигнатурами.

## События
- `proc_scanner.finding`: поля `severity` (critical, high, medium, low), `rule`, `message`, `kind` (process или autorun), `name`, `path`, `location`, а также `pid` и `command`, если есть. Каждая находка идёт отдельным событием, поэтому видна в таблице панели.
- `proc_scanner.report`: итог (`command`, `entries`, `findings`, `unreadable`, `signatures`). Поля `severity` в нём нет, чтобы панель не считала его находкой.

## Правила
| Правило | Важность | Условие |
|---|---|---|
| `location.temp` | high для автозагрузки, medium для процесса | запуск из папки Temp или tmp |
| `location.user_drop` | high / medium | запуск из Downloads, Users/Public или корзины |
| `location.appdata` | medium / low | запуск из AppData |
| `proc.deleted_image` | high | процесс работает, а его файла на диске нет |
| `autorun.missing_file` | low | запись автозагрузки указывает на несуществующий файл |
| `name.double_extension` | high | имя вроде invoice.pdf.exe |
| `name.system_mimic` | high | имя системной программы вне её папки |
| `name.lookalike` | medium | имя отличается от системной программы на один символ |
| `autorun.script_host` | medium | автозапуск через powershell, wscript, cscript, mshta, rundll32, regsvr32, cmd /c и подобные |
| `autorun.obfuscated_command` | high | скрытое окно, закодированная команда, загрузка из сети |
| имя сигнатуры или `signature.match` | critical (infected) или medium (suspicious) | сработала база AVScan |

Правила простые и объяснимые, поэтому возможны ложные срабатывания: многие законные программы живут в AppData, а имя вроде `service.exe` похоже на `services.exe`. Это подсказки для проверки вручную, а не приговор.

## Ограничения
- Процессы без доступа к пути (системные, чужие сессии без прав) считаются в `unreadable` и правилами не проверяются.
- Не проверяются планировщик заданий, службы, WMI-подписки, драйверы и разделы Winlogon. Это вторая версия.
- База сигнатур необязательна: без `db/signatures.db` работают только правила.
- Подпись файлов (Authenticode) не проверяется.
