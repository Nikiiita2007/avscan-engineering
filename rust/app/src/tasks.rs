use crate::form::selected_scan_args;
use crate::theme::{self, AMBER, BLUE, GREEN, MUTED, RED};
use eframe::egui;
use serde_json::{json, Value};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Task {
    #[default]
    Antivirus,
    Integrity,
    Backup,
    Processes,
    WindowsLogs,
    TextLogs,
    Network,
    Configuration,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Input {
    None,
    Folder,
    Folders,
    Files,
    FilesOrFolders,
}

impl Task {
    pub const ALL: [Self; 8] = [
        Self::Antivirus,
        Self::Integrity,
        Self::Backup,
        Self::Processes,
        Self::WindowsLogs,
        Self::TextLogs,
        Self::Network,
        Self::Configuration,
    ];

    pub fn from_module(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|task| task.module() == id)
    }

    pub fn module(self) -> &'static str {
        match self {
            Self::Antivirus => "antivirus",
            Self::Integrity => "integrity_monitor",
            Self::Backup => "backup_verifier",
            Self::Processes => "proc_scanner",
            Self::WindowsLogs => "windows_event_adapter",
            Self::TextLogs => "log_hunter",
            Self::Network => "net_analyzer",
            Self::Configuration => "vuln_scanner",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Antivirus => "Антивирус",
            Self::Integrity => "Изменения файлов",
            Self::Backup => "Резервные копии",
            Self::Processes => "Процессы и автозагрузка",
            Self::WindowsLogs => "Журналы Windows",
            Self::TextLogs => "Текстовые журналы",
            Self::Network => "Сетевой захват",
            Self::Configuration => "Файлы проекта",
        }
    }

    pub fn input(self) -> Input {
        match self {
            Self::Backup => Input::Folder,
            Self::Integrity => Input::Folders,
            Self::Processes | Self::WindowsLogs | Self::Network => Input::None,
            Self::TextLogs => Input::Files,
            Self::Configuration | Self::Antivirus => Input::FilesOrFolders,
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Antivirus => "Выберите файлы или папки, которые хотите проверить на угрозы.",
            Self::Integrity => "Объедините папки в профиль. Сохраните эталон и сверяйте его вручную или включайте наблюдение на время работы.",
            Self::Backup => "Сохраните эталон папки с резервной копией, затем сверьте её и попробуйте восстановить несколько файлов.",
            Self::Processes => "Сравните запущенные программы и автозагрузку с сохранённым эталоном. Подписи проверяются по локальным данным Windows.",
            Self::WindowsLogs => "Посмотрите находки и состояние чтения журналов «Приложение», «Система» и «Безопасность».",
            Self::TextLogs => "Выберите текстовые журналы входа, чтобы найти повторяющиеся сбои аутентификации и другие подозрительные события.",
            Self::Network => "Откройте сохранённый PCAP или PCAPNG до 512 МиБ. Анализ выполняется на компьютере и занимает до 60 секунд.",
            Self::Configuration => "Проверьте файл или папку проекта на случайно сохранённые ключи, устаревшие зависимости и рискованные настройки Docker.",
        }
    }

    pub fn commands(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Antivirus | Self::Network | Self::Integrity | Self::Processes => &[],
            Self::Backup => &[
                ("backup.test_background", "Сверить и восстановить выборку"),
                ("backup.catalog_background", "Сохранить эталон"),
            ],
            Self::WindowsLogs => &[("winlog.collect", "Прочитать журналы")],
            Self::TextLogs => &[("log.hunt", "Проверить журналы")],
            Self::Configuration => &[("vuln.scan_files", "Проверить файлы проекта")],
        }
    }

    pub fn args(self, paths: &str) -> Result<Value, &'static str> {
        match self.input() {
            Input::None if self == Self::Processes => Ok(json!({"signatures": false})),
            Input::None => Ok(json!({})),
            input => {
                let args = selected_scan_args(paths)?;
                if input == Input::Folder && args["paths"].as_array().is_some_and(|p| p.len() != 1)
                {
                    return Err("Выберите одну папку.");
                }
                Ok(args)
            }
        }
    }
}

pub fn state_label(state: &str) -> (&str, egui::Color32) {
    match state {
        "running" => ("Проверка идёт", BLUE),
        "stopped" => ("Проверка остановлена", AMBER),
        "interrupted" => ("Проверка прервана при закрытии AVScan", AMBER),
        "incomplete" => ("Проверка прервана", RED),
        "captured" => ("Эталон сохранён", GREEN),
        "verified" => ("Совпадает с эталоном", GREEN),
        "differences" => ("Есть отличия от эталона", AMBER),
        "restored" => ("Пробное восстановление завершено", GREEN),
        "watching" => ("Наблюдение включено", GREEN),
        "review" => ("Проверьте изменения перед сохранением", BLUE),
        "reconciling" => ("Пропущены события. Идёт контрольная сверка", AMBER),
        "unwatched" => ("Наблюдение выключено", MUTED),
        "collected" => ("Журналы прочитаны", GREEN),
        "partial" => ("Журналы прочитаны частично", AMBER),
        "canceling" => ("Запрошена остановка", MUTED),
        "idle" => ("Активной операции нет", MUTED),
        other => (other, MUTED),
    }
}

pub fn error_hint(error: &str) -> Option<&'static str> {
    if error.contains("outside command_roots") || error.contains("outside the allowed") {
        Some("Выберите файл или папку внутри разрешённой области AVScan.")
    } else if error.contains("no baseline")
        || error.contains("no catalogue")
        || error.contains("no catalog")
    {
        Some("Сначала сохраните эталон для этой папки.")
    } else if error.contains("already exists") {
        Some("Эталон этой папки уже сохранён. Теперь можно запустить сверку.")
    } else if error.contains("no catalogue files fit") {
        Some("В эталоне нет файлов, подходящих для пробного восстановления.")
    } else if error.contains("no OSV archives for Cargo or npm") {
        Some("В выбранной папке нет архивов Cargo и npm.")
    } else if error.contains("OSV archive changed") {
        Some("Архив обновился во время подготовки. Запустите подготовку повторно.")
    } else if error.contains("operation in progress") {
        Some("Модуль занят другой проверкой. Подождите несколько секунд и повторите.")
    } else {
        None
    }
}

fn count(value: &Value, key: &str) -> u64 {
    value[key].as_u64().unwrap_or_default()
}

pub fn report_status(value: &Value) -> (&str, egui::Color32) {
    if let Some(state) = value["state"].as_str() {
        return state_label(state);
    }
    let summary = &value["summary"];
    let findings = count(value, "alerts")
        + count(value, "findings")
        + count(summary, "critical")
        + count(summary, "high")
        + count(summary, "medium")
        + count(summary, "low");
    if count(value, "errors") > 0 {
        ("Есть ошибки чтения", AMBER)
    } else if findings > 0 {
        ("Есть находки", AMBER)
    } else if value["scanned_files"].as_u64() == Some(0) {
        ("Нет подходящих файлов для проверки", AMBER)
    } else if value["parsed"].as_u64() == Some(0) {
        ("Записи входа не распознаны", AMBER)
    } else {
        ("Проверка завершена", GREEN)
    }
}

pub fn report(ui: &mut egui::Ui, value: &Value) {
    let (label, color) = report_status(value);
    theme::status(ui, label, color);
    if let Some(warning) = value["warning"].as_str() {
        ui.colored_label(AMBER, warning);
    }
    ui.horizontal_wrapped(|ui| {
        for (key, label) in [
            ("checked", "Обработано файлов"),
            ("files", "Файлов"),
            ("sampled_files", "Восстановлено файлов"),
            ("scanned_files", "Проверено файлов"),
            ("locked_dependencies", "Версий из lock-файлов"),
            ("rejected_lockfiles", "Ошибок формата lock-файла"),
            ("skipped_files", "Пропущено"),
            ("entries", "Проверено записей"),
            ("findings", "Находок"),
            ("alerts", "Находок"),
            ("lines", "Строк прочитано"),
            ("parsed", "Записей распознано"),
            ("unreadable", "Нет доступа"),
            ("errors", "Ошибок чтения"),
            ("added", "Добавлено"),
            ("changed", "Изменено"),
            ("missing", "Отсутствует"),
            ("removed", "Исчезло"),
            ("path_changed", "Сменился путь"),
            ("file_changed", "Изменился файл"),
            ("unresolved", "Не удалось уточнить"),
            ("records", "Событий прочитано"),
            ("skipped_links", "Пропущено ссылок и специальных файлов"),
        ] {
            if let Some(n) = value[key].as_u64() {
                ui.label(format!("{label} — {n}"));
            }
        }
        let summary = &value["summary"];
        if summary.is_object() {
            let findings = ["critical", "high", "medium", "low"]
                .iter()
                .map(|key| count(summary, key))
                .sum::<u64>();
            ui.label(format!("Находок — {findings}"));
        }
    });

    if let Some(changes) = value["changes"].as_array() {
        for change in changes.iter().take(6) {
            let kind = match change["kind"].as_str() {
                Some("added") => "Добавлен",
                Some("changed") => "Изменён",
                Some("missing") => "Отсутствует",
                _ => continue,
            };
            if let Some(path) = change["path"].as_str() {
                ui.label(format!("{kind} — {path}"));
            }
        }
    }

    if let Some(channels) = value["channels"].as_array() {
        for channel in channels {
            let name = match channel["channel"].as_str().unwrap_or_default() {
                "Application" => "Приложение",
                "System" => "Система",
                "Security" => "Безопасность",
                other => other,
            };
            if channel["access_denied"] == true {
                ui.colored_label(AMBER, format!("{name} — нет доступа"));
            } else if let Some(error) = channel["error"].as_str() {
                ui.colored_label(AMBER, format!("{name} — {error}"));
            } else {
                ui.label(format!(
                    "{name} — {} новых записей",
                    count(channel, "records")
                ));
                if let Some(span) = channel["unread_record_span"].as_u64() {
                    ui.small(format!("Разница номеров записей — {span}"));
                }
                if let Some(ms) = channel["read_lag_ms"].as_u64() {
                    ui.small(format!("Отставание чтения — {} с", ms / 1_000));
                }
                if let Some(pending) = channel["pending_batches"].as_u64() {
                    ui.small(format!("Ожидают подтверждения — {pending} пачек"));
                }
            }
        }
    }

    if let Some(databases) = value["advisory_databases"].as_array() {
        for database in databases {
            let ecosystem = database["ecosystem"].as_str().unwrap_or_default();
            let state = match database["state"].as_str() {
                Some("checked") => "база прочитана",
                Some("partial") => "база прочитана частично",
                Some("error") => "ошибка чтения базы",
                Some("index_required") => "нужно подготовить базу в настройках",
                _ => "архив базы отсутствует",
            };
            let color = if database["state"] == "checked" {
                MUTED
            } else {
                AMBER
            };
            ui.colored_label(color, format!("OSV · {ecosystem} — {state}"));
            if let Some(date) = database["newest_advisory_modified"].as_str() {
                ui.small(format!("Самое позднее обновление бюллетеня — {date}"));
            }
            if let Some(modified) = database["file_modified_unix"].as_u64() {
                if let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                {
                    ui.small(format!(
                        "Локальный архив обновлён дней назад — {}",
                        now.as_secs().saturating_sub(modified) / 86_400
                    ));
                }
            }
        }
    }

    if let Some(items) = value["findings"].as_array() {
        for item in items.iter().take(6) {
            if let Some(message) = item["message"].as_str() {
                ui.label(message);
            }
            if let Some(dependency) = item["dependency"].as_object() {
                let fix = dependency
                    .get("fixed_version")
                    .and_then(Value::as_str)
                    .unwrap_or("не указана в бюллетене");
                ui.label(format!("Исправленная версия — {fix}"));
            }
            if let Some(path) = item["file"].as_str() {
                ui.colored_label(MUTED, format!("{path} · строка {}", count(item, "line")));
            }
        }
        if items.len() > 6 {
            ui.label("Полный список доступен в подробностях.");
        }
    }
    if value["truncated"].as_bool() == Some(true) {
        let message = match value["stop_reason"].as_str() {
            Some("file_budget") => "Достигнут лимит файлов.",
            Some("entry_budget") => "Достигнут лимит объектов обхода.",
            Some("time_budget") => "Истёк лимит времени проверки.",
            Some("dependency_budget") => "Достигнут лимит версий из lock-файлов.",
            _ => "Часть находок не поместилась в отчёт.",
        };
        ui.colored_label(AMBER, message);
    }

    if value["phase"] == "restore" {
        ui.label("Проверяется пробное восстановление");
        let done = count(value, "restored_bytes");
        let total = count(value, "restore_total_bytes");
        if total > 0 {
            ui.add(egui::ProgressBar::new((done as f64 / total as f64) as f32).show_percentage());
        }
    }
    if let Some(message) = value["message"].as_str() {
        ui.colored_label(AMBER, error_hint(message).unwrap_or(message));
    }
    if let Some(verification) = value["verification"].as_object() {
        let integrity = match verification.get("integrity").and_then(Value::as_str) {
            Some("confirmed") => "Целостность подтверждена",
            Some("differences") => "Обнаружены отличия от эталона",
            _ => "Полная сверка целостности в этой операции не выполнялась",
        };
        ui.label(integrity);
        if verification.get("sample_restore").and_then(Value::as_str) == Some("confirmed") {
            ui.label("Выборка восстановлена и сверена с эталоном");
        } else {
            let status = match verification.get("sample_restore").and_then(Value::as_str) {
                Some("skipped") => "Восстановление пропущено из-за отличий от эталона",
                Some("incomplete") => "Восстановление выборки прервано",
                _ => "Пробное восстановление в этой операции не выполнялось",
            };
            ui.label(status);
        }
        ui.label("Полное восстановление не проверено");
    }
    let large = &value["large_sample"];
    if large["state"] == "verified" {
        let name = large["file"].as_str().unwrap_or_default();
        let size = count(large, "bytes") as f64 / (1024.0 * 1024.0);
        ui.label(format!("Крупный файл проверен — {name} ({size:.1} МиБ)"));
    } else if large["state"] == "no_candidate" {
        ui.label(format!(
            "В эталоне нет крупного файла до {} МиБ",
            count(large, "limit_mib")
        ));
    }
    if let Some(destination) = value["destination"].as_str() {
        ui.label("Папка пробного восстановления");
        ui.add(egui::Label::new(destination).wrap().selectable(true));
        if ui.button("Скопировать путь").clicked() {
            ui.ctx().copy_text(destination.to_string());
        }
    }

    egui::CollapsingHeader::new("Подробности результата").show(ui, |ui| {
        egui::ScrollArea::vertical()
            .max_height(240.0)
            .show(ui, |ui| {
                ui.monospace(serde_json::to_string_pretty(value).unwrap_or_default());
            });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guided_process_check_avoids_the_long_signature_pass() {
        assert_eq!(
            Task::Processes.args("").unwrap(),
            json!({"signatures": false})
        );
        assert_eq!(Task::WindowsLogs.args("").unwrap(), json!({}));
    }

    #[test]
    fn guided_paths_cannot_start_without_an_absolute_target() {
        assert!(Task::Backup.args("").is_err());
        assert!(Task::Configuration.args("relative/file").is_err());
        let path = std::env::temp_dir();
        let path = path.to_string_lossy();
        assert_eq!(
            Task::Integrity.args(&path).unwrap(),
            json!({"paths": [&path]})
        );
        assert!(Task::Backup.args(&format!("{path}\n{path}")).is_err());
        assert_eq!(
            Task::Integrity.args(&format!("{path}\n{path}")).unwrap()["paths"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn report_status_distinguishes_empty_scans_read_errors_and_findings() {
        assert_eq!(
            report_status(&json!({"scanned_files": 0})).0,
            "Нет подходящих файлов для проверки"
        );
        assert_eq!(report_status(&json!({"errors": 1})).0, "Есть ошибки чтения");
        assert_eq!(
            report_status(&json!({"summary": {"high": 1}})).0,
            "Есть находки"
        );
    }
}
