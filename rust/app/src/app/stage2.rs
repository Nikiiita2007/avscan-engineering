use super::*;
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct StageTwo {
    pub(super) process_versions: Option<Value>,
    pub(super) profiles: Option<Value>,
    pub(super) profile_updates: BTreeMap<String, Value>,
    pub(super) windows_findings: Vec<Value>,
    pub(super) export: Option<Result<PathBuf, String>>,
    pub(super) export_running: bool,
    pub(super) capture: Option<Result<Value, String>>,
    pub(super) capture_running: bool,
    pub(super) capture_available: bool,
    pub(super) capture_canceling: bool,
    pub(super) recovered_captures: Vec<crate::capture::RecoveredCapture>,
    pub(super) recovery_error: Option<String>,
    deletion: Option<String>,
    profile_name: String,
    profile_seconds: Option<u64>,
    rollback: Option<(Task, String, Value)>,
}

impl StageTwo {
    pub(super) fn add_windows_finding(&mut self, data: Value) -> bool {
        let Some(id) = data["finding_id"].as_str() else {
            return false;
        };
        if self
            .windows_findings
            .iter()
            .any(|row| row["finding_id"] == id)
        {
            return false;
        }
        self.windows_findings.push(data);
        self.windows_findings.sort_by_key(|row| {
            row["finding_id"]
                .as_str()
                .and_then(|id| id.split('-').next())
                .and_then(|time| time.parse::<u128>().ok())
                .unwrap_or_default()
        });
        if self.windows_findings.len() > 500 {
            self.windows_findings.remove(0);
        }
        true
    }
}

fn action(task: Task, command: &str, args: Value) -> Action {
    Action::Run(task.module().into(), command.into(), args)
}

impl App {
    pub(super) fn refresh_profile_form(&mut self, restore_paths: bool) {
        let name = self.stage2.profile_name.trim().to_lowercase();
        let selected = self
            .stage2
            .profiles
            .as_ref()
            .and_then(|profiles| profiles["profiles"].as_array())
            .and_then(|items| {
                items.iter().find(|item| {
                    item["name"]
                        .as_str()
                        .is_some_and(|label| label.to_lowercase() == name)
                })
            });
        let Some(profile) = selected else { return };
        if restore_paths {
            if let Some(active) = active_profile_version(profile) {
                let paths = active["roots"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join("\n");
                self.task_paths.insert(Task::Integrity, paths);
                self.stage2.profile_seconds = active["poll_seconds"].as_u64();
            }
        }
    }

    pub(super) fn clear_profile_result(&mut self) {
        let name = self.stage2.profile_name.trim().to_lowercase();
        self.stage2
            .profile_updates
            .retain(|label, _| label.to_lowercase() != name);
    }

    pub(super) fn draw_stage2_options(&mut self, ui: &mut egui::Ui, task: Task) -> Option<Action> {
        theme::card()
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                match task {
                    Task::Processes => self.process_options(ui),
                    Task::Integrity => self.profile_options(ui),
                    Task::Network => self.capture_options(ui),
                    _ => None,
                }
            })
            .inner
    }

    fn ready(&self, task: Task, command: &str) -> bool {
        self.running == 0 && self.command_available(task.module(), command)
    }

    fn process_options(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        let task = Task::Processes;
        let mut next = None;
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    self.ready(task, "proc.compare"),
                    theme::primary("Снять и сравнить"),
                )
                .clicked()
            {
                next = Some(action(task, "proc.compare", json!({})));
            }
            if ui
                .add_enabled(
                    self.ready(task, "system.audit"),
                    egui::Button::new("Быстрая проверка"),
                )
                .clicked()
            {
                next = Some(action(
                    task,
                    "system.audit",
                    task.args("").expect("process audit arguments"),
                ));
            }
        });
        if let Some(Ok(Some(report))) = self.module_results.get(task.module()) {
            if let Some(token) = report["token"].as_str() {
                let first = report["baseline"]["active"].as_u64() == Some(0);
                let label = if first {
                    "Подтвердить первый эталон"
                } else {
                    "Подтвердить новый эталон"
                };
                if ui
                    .add_enabled(
                        self.ready(task, "proc.baseline_commit"),
                        egui::Button::new(label),
                    )
                    .clicked()
                {
                    next = Some(action(
                        task,
                        "proc.baseline_commit",
                        json!({"token": token}),
                    ));
                }
            }
        }
        if ui
            .add_enabled(
                self.ready(task, "proc.baseline_status"),
                egui::Button::new("Обновить список версий"),
            )
            .clicked()
        {
            next = Some(action(task, "proc.baseline_status", json!({})));
        }
        let can_rollback = self.ready(task, "proc.baseline_rollback");
        if let Some(history) = &self.stage2.process_versions {
            if let Some(versions) = history["versions"].as_array() {
                for version in versions {
                    let Some(id) = version["id"].as_u64() else {
                        continue;
                    };
                    ui.horizontal_wrapped(|ui| {
                        if history["active"] == id {
                            ui.label(format!("Версия {id} · активна"));
                        } else {
                            ui.label(format!("Версия {id}"));
                            let label = format!("Вернуть версию {id}");
                            if ui
                                .add_enabled(can_rollback, egui::Button::new(&label))
                                .clicked()
                            {
                                self.stage2.rollback = Some((task, label, json!({"version": id})));
                            }
                        }
                    });
                }
            }
        }
        self.confirm_rollback(ui, task, "proc.baseline_rollback")
            .or(next)
    }

    fn confirm_rollback(&mut self, ui: &mut egui::Ui, task: Task, command: &str) -> Option<Action> {
        let (_, label, args) = self
            .stage2
            .rollback
            .as_ref()
            .filter(|(kind, _, _)| *kind == task)?;
        let args = args.clone();
        let label = label.clone();
        let ready = self.ready(task, command);
        let mut next = None;
        ui.group(|ui| {
            ui.label(format!("{label}?"));
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(ready, egui::Button::new("Подтвердить возврат"))
                    .clicked()
                {
                    self.stage2.rollback = None;
                    next = Some(action(task, command, args));
                }
                if ui.button("Отмена").clicked() {
                    self.stage2.rollback = None;
                }
            });
        });
        next
    }

    fn profile_options(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        let task = Task::Integrity;
        let mut next = None;
        let selected = self
            .stage2
            .profiles
            .as_ref()
            .and_then(|value| value["profiles"].as_array())
            .and_then(|items| {
                items.iter().find(|item| {
                    item["name"].as_str().is_some_and(|name| {
                        name.to_lowercase() == self.stage2.profile_name.trim().to_lowercase()
                    })
                })
            })
            .cloned();
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    self.ready(task, "integrity.profiles"),
                    egui::Button::new("Обновить профили"),
                )
                .clicked()
            {
                next = Some(action(task, "integrity.profiles", json!({})));
            }
            if ui.button("Новый профиль").clicked() {
                self.stage2.profile_name.clear();
                self.stage2.profile_seconds = Some(60);
                self.task_paths.remove(&task);
            }
        });
        if let Some(items) = self
            .stage2
            .profiles
            .as_ref()
            .and_then(|profiles| profiles["profiles"].as_array())
        {
            let mut select = None;
            egui::ComboBox::from_id_salt("integrity-profile-list")
                .selected_text(
                    selected
                        .as_ref()
                        .and_then(|p| p["name"].as_str())
                        .unwrap_or("Сохранённые профили"),
                )
                .show_ui(ui, |ui| {
                    for item in items {
                        let name = item["name"].as_str().unwrap_or_default();
                        let label = if item["watching"] == true {
                            format!("{name} · наблюдение")
                        } else {
                            name.into()
                        };
                        if ui
                            .selectable_label(item["name"] == self.stage2.profile_name, label)
                            .clicked()
                        {
                            select = Some(item.clone());
                        }
                    }
                });
            if let Some(profile) = select {
                self.stage2.profile_name = profile["name"].as_str().unwrap_or_default().into();
                self.refresh_profile_form(true);
                self.stage2.rollback = None;
            }
        }
        if let Some(profile) = &selected {
            let name = profile["name"].as_str().unwrap_or_default();
            let watching = profile["watching"] == true;
            let watch = if watching {
                "integrity.profile_unwatch"
            } else {
                "integrity.profile_watch"
            };
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        self.ready(task, "integrity.profile_check"),
                        theme::primary("Сверить папки"),
                    )
                    .clicked()
                {
                    next = Some(action(
                        task,
                        "integrity.profile_check",
                        json!({"name": name}),
                    ));
                }
                let label = if watching {
                    "Остановить наблюдение"
                } else {
                    "Наблюдать"
                };
                if ui
                    .add_enabled(self.ready(task, watch), egui::Button::new(label))
                    .clicked()
                {
                    next = Some(action(task, watch, json!({"name": name})));
                }
            });
            if let Some(versions) = profile["versions"].as_array() {
                egui::CollapsingHeader::new("Версии эталона")
                    .id_salt(name)
                    .show(ui, |ui| {
                        for (index, version) in versions.iter().enumerate() {
                            let label = format!("Версия {}", versions.len() - index);
                            if profile["active"] == version["id"] {
                                ui.label(format!("{label} · активна"));
                            } else if ui
                                .add_enabled(
                                    self.ready(task, "integrity.profile_rollback"),
                                    egui::Button::new(format!("Вернуть · {label}")),
                                )
                                .clicked()
                            {
                                self.stage2.rollback = Some((
                                    task,
                                    format!("Вернуть эталон и папки · {label}"),
                                    json!({"name": name, "version": version["id"]}),
                                ));
                            }
                        }
                    });
            }
        }
        ui.separator();
        let label = ui.label("Имя профиля");
        ui.text_edit_singleline(&mut self.stage2.profile_name)
            .labelled_by(label.id);
        #[cfg(windows)]
        if ui.button("Добавить папку…").clicked() {
            next = Some(Action::Pick(task, true));
        }
        let paths = self.task_paths.entry(task).or_default();
        let label = ui.label("Папки профиля");
        let edit = egui::TextEdit::multiline(paths)
            .desired_rows(3)
            .desired_width(f32::INFINITY)
            .hint_text("Одна папка в строке");
        ui.add(edit).labelled_by(label.id);
        let args = task.args(paths);
        let label = ui.label("Интервал наблюдения");
        let seconds = self.stage2.profile_seconds.get_or_insert(60);
        ui.add(egui::DragValue::new(seconds).range(5..=3600).suffix(" с"))
            .labelled_by(label.id);
        let seconds = *seconds;
        let name = self.stage2.profile_name.trim();
        if ui
            .add_enabled(
                self.ready(task, "integrity.profile_prepare") && !name.is_empty() && args.is_ok(),
                egui::Button::new("Подготовить эталон"),
            )
            .clicked()
        {
            let mut args = args.expect("validated folders");
            args["name"] = json!(name);
            args["poll_seconds"] = json!(seconds);
            next = Some(action(task, "integrity.profile_prepare", args));
        }
        if let Some(Ok(Some(review))) = self.module_results.get(task.module()) {
            if let (Some(token), Some(profile)) =
                (review["token"].as_str(), review["profile"].as_str())
            {
                if ui
                    .add_enabled(
                        self.ready(task, "integrity.profile_commit"),
                        egui::Button::new(format!("Подтвердить эталон «{profile}»")),
                    )
                    .clicked()
                {
                    next = Some(action(
                        task,
                        "integrity.profile_commit",
                        json!({"name": profile, "token": token}),
                    ));
                }
            }
        }
        self.confirm_rollback(ui, task, "integrity.profile_rollback")
            .or(next)
    }

    fn capture_options(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        if let Some(error) = &self.stage2.recovery_error {
            show_error(ui, error);
        }
        if !self.command_available(Task::Network.module(), "net.import") {
            ui.colored_label(AMBER, "Модуль сетевого импорта недоступен.");
            return None;
        }
        #[cfg(windows)]
        if ui
            .add_enabled(
                !self.stage2.capture_running,
                theme::primary("Выбрать PCAP или PCAPNG…"),
            )
            .clicked()
        {
            return Some(Action::PickCapture);
        }
        if self.stage2.capture_running {
            if ui
                .add_enabled(
                    !self.stage2.capture_canceling,
                    egui::Button::new("Остановить"),
                )
                .clicked()
            {
                return Some(Action::CancelCapture);
            }
        } else if self.stage2.capture_available && ui.button("Повторить анализ").clicked()
        {
            return Some(Action::RepeatCapture);
        }
        let mut action = None;
        if !self.stage2.recovered_captures.is_empty() {
            ui.separator();
            ui.strong("Копии из предыдущего сеанса");
            for entry in &self.stage2.recovered_captures {
                ui.push_id(&entry.id, |ui| {
                    ui.label(format!(
                        "{} · {} КиБ",
                        entry.name,
                        entry.bytes.div_ceil(1024)
                    ));
                    ui.horizontal_wrapped(|ui| {
                        if self.stage2.deletion.as_deref() == Some(entry.id.as_str()) {
                            if ui
                                .add_enabled(
                                    !self.stage2.capture_running,
                                    egui::Button::new("Подтвердить удаление"),
                                )
                                .clicked()
                            {
                                self.stage2.deletion = None;
                                action = Some(Action::DeleteRecoveredCapture(entry.id.clone()));
                            }
                            if ui.button("Отмена").clicked() {
                                self.stage2.deletion = None;
                            }
                        } else {
                            if ui
                                .add_enabled(
                                    !self.stage2.capture_running,
                                    egui::Button::new("Повторить анализ"),
                                )
                                .clicked()
                            {
                                action = Some(Action::AnalyzeRecoveredCapture(entry.id.clone()));
                            }
                            if ui
                                .add_enabled(
                                    !self.stage2.capture_running,
                                    egui::Button::new("Удалить копию"),
                                )
                                .clicked()
                            {
                                self.stage2.deletion = Some(entry.id.clone());
                            }
                        }
                    });
                });
            }
        }
        action
    }

    pub(super) fn draw_capture(&mut self, ui: &mut egui::Ui) {
        let Some(result) = &self.stage2.capture else {
            ui.colored_label(MUTED, "Выберите файл, чтобы начать анализ.");
            return;
        };
        let report = match result {
            Ok(report) => report,
            Err(error) => {
                show_error(ui, error);
                return;
            }
        };
        if let Some(name) = report["file_name"].as_str() {
            ui.label(name);
        }
        if self.stage2.capture_running {
            let label = if self.stage2.capture_canceling {
                "Остановка"
            } else if report["state"] == "copying" {
                "Копирование в профиль"
            } else {
                "Анализ захвата"
            };
            let bytes = report["progress"]["bytes_read"].as_u64().unwrap_or(0);
            let total = report["progress"]["total_bytes"].as_u64().unwrap_or(0);
            if total == 0 {
                show_pending(ui, label);
            } else {
                ui.add(egui::ProgressBar::new((bytes as f32 / total as f32).min(1.0)).text(label));
            }
        } else if report["state"] == "failed" {
            show_error(
                ui,
                report["error"]
                    .as_str()
                    .unwrap_or("Захват не удалось прочитать."),
            );
        } else if report["state"] == "finished" {
            let data = &report["report"];
            let reason = match data["stopped"].as_str() {
                Some("cancelled") => "Анализ остановлен",
                Some("time_limit") => "Достигнут лимит в 60 секунд",
                Some("size_limit") => "Достигнут лимит в 512 МиБ",
                Some("state_limit") => "Достигнут предел числа отслеживаемых адресов и правил",
                Some(_) => "Часть файла не удалось прочитать",
                None => "Анализ завершён",
            };
            theme::status(
                ui,
                reason,
                if data["stopped"].is_null() {
                    GREEN
                } else {
                    AMBER
                },
            );
            if let Some(detail) = data["detail"].as_str() {
                ui.small(detail);
            }
            ui.label(format!(
                "Пакетов — {}. Распознано — {}. Находок — {}.",
                data["stats"]["packets"], data["stats"]["decoded"], data["stats"]["alerts"]
            ));
            if data["packets_without_timestamp"].as_u64().unwrap_or(0) > 0 {
                ui.small(format!(
                    "Без времени захвата — {}. Пропущены при анализе.",
                    data["packets_without_timestamp"]
                ));
            }
            if data["stats"]["alerts"].as_u64().unwrap_or(0) > 0
                && ui.button("Открыть находки").clicked()
            {
                self.open_findings(Task::Network);
            }
        }
    }

    pub(super) fn draw_integrity_background(&self, ui: &mut egui::Ui) {
        let name = self.stage2.profile_name.trim();
        let status = self
            .stage2
            .profile_updates
            .iter()
            .find(|(profile, _)| profile.eq_ignore_ascii_case(name))
            .map(|(_, report)| report);
        if let Some(report) = status {
            ui.separator();
            ui.strong("Фоновое наблюдение");
            draw_profile_report(ui, report);
        }
    }
}

fn active_profile_version(profile: &Value) -> Option<&Value> {
    profile["versions"]
        .as_array()?
        .iter()
        .find(|version| version["id"] == profile["active"])
}

pub(super) fn draw_profile_report(ui: &mut egui::Ui, value: &Value) {
    tasks::report(ui, value);
    if value["reconciled"] == true {
        ui.colored_label(
            AMBER,
            "Поток событий прерывался. Выполнена полная контрольная сверка.",
        );
    }
    if let Some(error) = value["watcher_error"].as_str() {
        ui.colored_label(
            AMBER,
            format!("Подсказки об изменениях недоступны. Работает сверка по таймеру. {error}"),
        );
    }
    if let Some(error) = value["message"].as_str() {
        ui.colored_label(AMBER, error);
    }
    if let Some(folders) = value["folders"].as_array() {
        for folder in folders {
            let name = folder["root"].as_str().unwrap_or_default();
            egui::CollapsingHeader::new(name)
                .default_open(folders.len() == 1)
                .show(ui, |ui| match folder["state"].as_str() {
                    Some("folder_added") => {
                        ui.label("Папка войдёт в этот эталон.");
                    }
                    Some("folder_removed") => {
                        ui.label("Папка будет исключена из этого эталона.");
                    }
                    _ => tasks::report(ui, folder),
                });
        }
    }
}

pub(super) fn draw_process_report(ui: &mut egui::Ui, value: &Value) {
    tasks::report(ui, value);
    if value["truncated"] == true {
        ui.colored_label(
            AMBER,
            "Показана часть списка изменений. Счётчики относятся ко всему снимку.",
        );
    }
    let Some(rows) = value["changes"].as_array() else {
        return;
    };
    for row in rows {
        let name = row["name"].as_str().unwrap_or_default();
        let change = match row["change"].as_str() {
            Some("added") => "Добавлено",
            Some("initial") => "Первый снимок",
            Some("removed") => "Исчезло",
            Some("path_changed") => "Сменился путь",
            _ => "Изменился файл",
        };
        let title = match row["pid"].as_u64() {
            Some(pid) => format!("{change} · {name} · PID {pid}"),
            None => format!("{change} · {name} · автозагрузка"),
        };
        egui::CollapsingHeader::new(title)
            .id_salt((row["location"].to_string(), row["path"].to_string()))
            .show(ui, |ui| {
                for path in ["previous_path", "path"] {
                    if let Some(value) = row[path].as_str().filter(|text| !text.is_empty()) {
                        ui.add(egui::Label::new(value).wrap().selectable(true));
                    }
                }
                let label = match row["signature"].as_str() {
                    Some("trusted") => match row["signature_source"].as_str() {
                        Some("catalog") => "Подпись подтверждена по локальному каталогу Windows",
                        _ => "Встроенная подпись подтверждена локально",
                    },
                    Some("unsigned") => {
                        "Подпись отсутствует. При необходимости проверьте происхождение файла."
                    }
                    Some("invalid_digest") => "Подпись не совпадает с содержимым файла",
                    Some("revoked") => "Сертификат отозван",
                    Some("trust_unconfirmed") => {
                        "Доверие к подписи не подтверждено локальными данными"
                    }
                    Some("file_changed") => "Файл изменился в ходе проверки подписи",
                    Some(_) => "Подпись не удалось проверить",
                    None => return,
                };
                ui.label(label);
            });
    }
}
