//! The window: state of the orchestrator, the table of modules, the command form, the findings
//! and the log.

use crate::api::ModuleRow;
use crate::events::BusEvent;
use crate::findings::{self, Filter, Finding, ScanSnapshot, ScanState, Severity};
use crate::form::{default_arg, selected_scan_args, Form};
use crate::history::HistoryPage;
use crate::text;
use crate::theme::{self, ACCENT, AMBER, BLUE, GREEN, MUTED, ORANGE, RED};
use crate::tray::{Tray, TrayAction};
use crate::worker::{Command, Done, Event, Request, Worker};

use avscan_launcher as launcher;
use eframe::egui;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

fn state_text(state: &str) -> &str {
    match state {
        "running" => "работает",
        "starting" => "запускается",
        "restarting" => "перезапускается",
        "stopped" => "остановлен",
        "failed" => "ошибка",
        "finished" => "завершена",
        other => other,
    }
}

fn state_color(state: &str) -> egui::Color32 {
    match state {
        "running" => GREEN,
        "failed" => RED,
        "stopped" => MUTED,
        _ => AMBER,
    }
}

fn severity_color(severity: Severity) -> egui::Color32 {
    match severity {
        Severity::Critical => RED,
        Severity::High => ORANGE,
        Severity::Medium => AMBER,
        Severity::Low => BLUE,
    }
}

fn running_count(modules: &[ModuleRow]) -> usize {
    let mut count = 0;
    for row in modules {
        if row.state == "running" {
            count += 1;
        }
    }
    count
}

enum Phase {
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed(String),
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Modules,
    Check,
    Findings,
    History,
}

#[derive(Clone, Copy, PartialEq)]
enum ScopeChoice {
    Selected,
    All,
}

#[derive(Default)]
enum FileScan {
    #[default]
    Idle,
    Pending,
    Result(ScanSnapshot),
    NoReport,
    Failed(String),
}

/// What the user asked for in the last frame.
enum Action {
    Start,
    Stop,
    Module(String, &'static str),
    Run(String, String, Value),
}

pub struct App {
    ctx: egui::Context,
    args: Vec<String>,
    worker: Option<Worker>,
    phase: Phase,
    summary: Option<crate::worker::Summary>,
    modules: Vec<ModuleRow>,
    log: String,
    message: Option<String>,
    closing: bool,
    tab: Tab,
    form: Form,
    scan_paths: String,
    scan_scope: ScopeChoice,
    scan_history: Option<HistoryPage>,
    history_loading: bool,
    history_dirty: bool,
    history_error: Option<String>,
    exporting: bool,
    export_status: Option<Result<PathBuf, String>>,
    running: u32,
    note: Option<(bool, String)>,
    module_result: Option<Value>,
    findings: Vec<Finding>,
    next_seq: u64,
    filter: Filter,
    selected: Option<u64>,
    file_scan: FileScan,
    full_scan: Option<ScanSnapshot>,
    full_requested: bool,
    cancel_requested: bool,
    stream: String,
    tray: Option<Tray>,
    tooltip: String,
}

impl App {
    pub fn new(ctx: egui::Context, args: Vec<String>) -> Self {
        theme::apply(&ctx);
        let mut app = Self {
            ctx,
            args,
            worker: None,
            phase: Phase::Starting,
            summary: None,
            modules: Vec::new(),
            log: String::new(),
            message: None,
            closing: false,
            tab: Tab::Check,
            form: Form::default(),
            scan_paths: String::new(),
            scan_scope: ScopeChoice::Selected,
            scan_history: None,
            history_loading: false,
            history_dirty: false,
            history_error: None,
            exporting: false,
            export_status: None,
            running: 0,
            note: None,
            module_result: None,
            findings: Vec::new(),
            next_seq: 0,
            filter: Filter::default(),
            selected: None,
            file_scan: FileScan::Idle,
            full_scan: None,
            full_requested: false,
            cancel_requested: false,
            stream: String::new(),
            tray: Tray::new(),
            tooltip: String::new(),
        };
        app.start();
        app
    }

    fn start(&mut self) {
        self.modules.clear();
        self.log.clear();
        self.message = None;
        self.summary = None;
        self.findings.clear();
        self.selected = None;
        self.file_scan = FileScan::Idle;
        self.full_scan = None;
        self.full_requested = false;
        self.cancel_requested = false;
        self.scan_history = None;
        self.history_loading = false;
        self.history_dirty = false;
        self.history_error = None;
        self.exporting = false;
        self.export_status = None;
        self.stream.clear();
        self.note = None;
        self.running = 0;
        match launcher::parse_args(&self.args) {
            Ok(options) => {
                self.worker = Some(Worker::spawn(options, self.ctx.clone()));
                self.phase = Phase::Starting;
            }
            Err(text) => self.phase = Phase::Failed(text),
        }
    }

    /// Asks the worker to stop the modules. With `closing` the window closes when it is done.
    fn stop(&mut self, closing: bool) {
        self.closing = self.closing || closing;
        if let Some(worker) = &self.worker {
            worker.send(Command::Stop);
            self.phase = Phase::Stopping;
        }
    }

    fn module_action(&self, id: String, action: &'static str) {
        if let Some(worker) = &self.worker {
            worker.send(Command::Module { id, action });
        }
    }

    fn run_command(&mut self, module_id: String, command: String, args: Value) {
        if let Some(worker) = &self.worker {
            if module_id == "antivirus" {
                match command.as_str() {
                    "scan.file" => self.file_scan = FileScan::Pending,
                    "scan.full" => self.full_requested = true,
                    "scan.stop" => self.cancel_requested = true,
                    _ => {}
                }
            }
            let request = Request {
                module_id,
                command,
                args,
            };
            worker.send(Command::Run(request));
            self.running += 1;
            self.note = None;
            self.module_result = None;
        }
    }

    fn pump(&mut self) {
        let Some(worker) = &self.worker else {
            return;
        };
        let events: Vec<Event> = worker.events.try_iter().collect();
        for event in events {
            self.apply(event);
        }
    }

    fn take_event(&mut self, event: &BusEvent, update_scan: bool) {
        if update_scan {
            if let Some(snapshot) = ScanSnapshot::from_event(event) {
                if snapshot.state != ScanState::Running {
                    self.cancel_requested = false;
                }
                self.full_scan = Some(snapshot);
            }
        }
        if update_scan
            && event.source == "backup_verifier"
            && event.topic == "backup_verifier.report"
            && event.data.get("job_id").is_some()
            && (self
                .module_result
                .as_ref()
                .is_some_and(|current| current.get("job_id") == event.data.get("job_id"))
                || (self.module_result.is_none() && self.form.module == "backup_verifier"))
        {
            self.module_result = Some(event.data.clone());
        }
        self.next_seq += 1;
        if let Some(finding) = findings::finding_from(event, self.next_seq) {
            findings::push_finding(&mut self.findings, finding);
        }
    }

    fn finish_command(&mut self, done: Done) {
        self.running = self.running.saturating_sub(1);
        if done.module_id == "antivirus" {
            match done.command.as_str() {
                "scan.file" => {
                    self.file_scan = match done.result {
                        Ok(data) => data
                            .as_ref()
                            .and_then(ScanSnapshot::from_data)
                            .map_or(FileScan::NoReport, FileScan::Result),
                        Err(error) => FileScan::Failed(error),
                    };
                    return;
                }
                "scan.full" => self.full_requested = false,
                "scan.stop" if done.result.is_err() => self.cancel_requested = false,
                _ => {}
            }
        }
        let ok = done.result.is_ok();
        let detail = match done.result {
            Ok(_) if done.module_id == "antivirus" && done.command == "scan.full" => {
                "Фоновая проверка запущена".to_string()
            }
            Ok(_) if done.module_id == "antivirus" && done.command == "scan.stop" => {
                "Запрошена остановка".to_string()
            }
            Ok(data) => {
                let superseded = data.as_ref().is_some_and(|reply| {
                    reply["state"] == "running"
                        && reply.get("job_id").is_some()
                        && self.module_result.as_ref().is_some_and(|latest| {
                            latest.get("job_id") == reply.get("job_id")
                                && (latest["state"] != "running"
                                    || latest["checked"].as_u64().unwrap_or(0)
                                        > reply["checked"].as_u64().unwrap_or(0))
                        })
                });
                if !superseded {
                    self.module_result = data;
                }
                text::DONE_OK.to_string()
            }
            Err(reason) => {
                self.module_result = None;
                reason
            }
        };
        let head = format!("{}, {}", done.module_id, done.command);
        self.note = Some((ok, format!("{head}: {detail}")));
    }

    fn apply(&mut self, event: Event) {
        match event {
            Event::Starting => {}
            Event::Started(summary) => {
                self.summary = Some(summary);
                if !matches!(self.phase, Phase::Stopping) {
                    self.phase = Phase::Running;
                    if self.tab == Tab::History {
                        self.refresh_history();
                    }
                }
            }
            Event::Modules(list) => {
                self.modules = list;
                self.message = None;
            }
            Event::ApiError(text) => self.message = Some(text),
            Event::Log(text) => self.log = text,
            Event::Failed(text) => {
                self.phase = Phase::Failed(text);
                self.worker = None;
                self.history_loading = false;
                self.exporting = false;
            }
            Event::Stopped => {
                self.phase = Phase::Stopped;
                self.worker = None;
                self.history_loading = false;
                self.exporting = false;
            }
            Event::Bus(event) => {
                if self.tab == Tab::History
                    && event.source == "antivirus"
                    && matches!(
                        event.topic.as_str(),
                        "antivirus.scan_report" | "antivirus.scan_done"
                    )
                {
                    if self.history_loading {
                        self.history_dirty = true;
                    } else {
                        self.refresh_history();
                    }
                }
                self.take_event(&event, true);
            }
            Event::History(list) => {
                // A snapshot from the live stream takes precedence over startup history.
                let update_scan = self.full_scan.is_none();
                for event in &list {
                    self.take_event(event, update_scan);
                }
            }
            Event::Lagged(count) => self.stream = format!("{}: {count}", text::LAGGED),
            Event::Stream(text) => {
                if self.tab == Tab::History && text == text::STREAM_OK {
                    self.refresh_history();
                }
                self.stream = text;
            }
            Event::ScanHistory(result) => {
                self.history_loading = false;
                match result {
                    Ok(page) => {
                        self.scan_history = Some(page);
                        self.history_error = None;
                    }
                    Err(error) => self.history_error = Some(error),
                }
                if std::mem::take(&mut self.history_dirty) && self.tab == Tab::History {
                    self.refresh_history();
                }
            }
            Event::ExportedHistory(result) => {
                self.exporting = false;
                self.export_status = Some(result);
            }
            Event::CommandDone(done) => self.finish_command(done),
        }
    }

    /// The close button must not kill the orchestrator: the modules are stopped first.
    fn handle_close(&mut self, ctx: &egui::Context) {
        let requested = ctx.input(|i| i.viewport().close_requested());
        let busy = self.worker.is_some();
        if requested && busy {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.stop(true);
        }
        if self.closing && !busy {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn tray_text(&self) -> String {
        let state = match &self.phase {
            Phase::Starting => text::PH_STARTING,
            Phase::Running => text::PH_RUNNING,
            Phase::Stopping => text::PH_STOPPING,
            Phase::Stopped => text::PH_STOPPED,
            Phase::Failed(_) => text::PH_FAILED,
        };
        let total = self.modules.len();
        let up = running_count(&self.modules);
        format!("{}: {state} ({up}/{total})", text::TRAY_TITLE)
    }

    /// Reacts to the tray menu and keeps the tooltip of the icon up to date. Quit goes through
    /// the usual close request, so the modules are stopped first.
    fn handle_tray(&mut self, ctx: &egui::Context) {
        let actions = match &self.tray {
            Some(tray) => tray.poll(),
            None => return,
        };
        for action in actions {
            match action {
                TrayAction::Show => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                TrayAction::Quit => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            }
        }
        let line = self.tray_text();
        if line != self.tooltip {
            if let Some(tray) = &self.tray {
                tray.set_tooltip(&line);
            }
            self.tooltip = line;
        }
    }

    fn running_text(&self) -> String {
        let Some(summary) = &self.summary else {
            return String::new();
        };
        if summary.attached {
            return format!(
                "Подключено к уже работающему AVScan, порт {}.",
                summary.port
            );
        }
        format!(
            "Работает, порт {}. Модули: {}.",
            summary.port,
            summary.modules.join(", ")
        )
    }

    fn supports_scan(&self, command: &str) -> bool {
        matches!(self.phase, Phase::Running)
            && self.modules.iter().any(|row| {
                row.id == "antivirus"
                    && row.state == "running"
                    && row.commands.iter().any(|name| name == command)
            })
    }

    fn full_is_running(&self) -> bool {
        self.full_scan
            .as_ref()
            .is_some_and(|snapshot| snapshot.state == ScanState::Running)
    }

    fn show_scan_actions(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        theme::card()
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.heading("Запустить проверку");
                let dropped = ui.input(|input| input.raw.dropped_files.clone());
                if !dropped.is_empty() {
                    self.scan_scope = ScopeChoice::Selected;
                    for file in dropped {
                        if !self.scan_paths.is_empty() && !self.scan_paths.ends_with('\n') {
                            self.scan_paths.push('\n');
                        }
                        self.scan_paths.push_str(&file.path().to_string_lossy());
                    }
                }
                ui.strong("Область проверки");
                ui.radio_value(
                    &mut self.scan_scope,
                    ScopeChoice::Selected,
                    "Выбранные файлы и папки",
                );
                ui.radio_value(
                    &mut self.scan_scope,
                    ScopeChoice::All,
                    "Все разрешённые папки",
                );

                let roots = self
                    .modules
                    .iter()
                    .find(|row| row.id == "antivirus")
                    .and_then(|row| row.scan_roots.as_deref());
                let can_start = self.running == 0;
                let can_background = self.supports_scan("scan.full")
                    && can_start
                    && !self.full_requested
                    && !self.full_is_running();
                match self.scan_scope {
                    ScopeChoice::Selected => {
                        let label = ui.label("Абсолютные пути, по одному в строке");
                        ui.add(
                            egui::TextEdit::multiline(&mut self.scan_paths)
                                .desired_width(f32::INFINITY)
                                .desired_rows(3)
                                .hint_text(r"C:\Users\Имя\AVScan-Scan\файл.txt"),
                        )
                        .labelled_by(label.id);
                        ui.colored_label(MUTED, "Можно перетащить файлы и папки в окно.");
                        let selection = selected_scan_args(&self.scan_paths);
                        if let Ok(args) = selection {
                            let count = args["paths"].as_array().map_or(0, Vec::len);
                            ui.small(format!("Выбрано путей: {count}"));
                            let mut action = None;
                            let background = self.supports_scan("scan.full");
                            let (ready, command) = if background {
                                (can_background, "scan.full")
                            } else {
                                (can_start && self.supports_scan("scan.file"), "scan.file")
                            };
                            if ui
                                .add_enabled(ready, theme::primary("Проверить выбранное"))
                                .clicked()
                            {
                                let mut args = args;
                                if background {
                                    args["scope"] = json!("selected");
                                }
                                action =
                                    Some(Action::Run("antivirus".into(), command.into(), args));
                            }
                            if action.is_some() {
                                return action;
                            }
                        } else if let Err(error) = selection {
                            ui.colored_label(
                                if self.scan_paths.trim().is_empty() {
                                    MUTED
                                } else {
                                    AMBER
                                },
                                error,
                            );
                        }
                    }
                    ScopeChoice::All => {
                        let has_roots = roots.is_some_and(|paths| !paths.is_empty());
                        if let Some(paths) = roots.filter(|paths| !paths.is_empty()) {
                            ui.small(format!("Разрешено папок: {}", paths.len()));
                            egui::ScrollArea::vertical()
                                .id_salt("antivirus_roots")
                                .max_height(105.0)
                                .show(ui, |ui| {
                                    for path in paths {
                                        ui.add(egui::Label::new(path).wrap().selectable(true));
                                    }
                                });
                        } else {
                            ui.colored_label(
                                AMBER,
                                "Список разрешённых папок недоступен или пуст.",
                            );
                        }
                        if ui
                            .add_enabled(
                                can_background && has_roots,
                                theme::primary("Проверить все указанные папки"),
                            )
                            .clicked()
                        {
                            return Some(Action::Run(
                                "antivirus".into(),
                                "scan.full".into(),
                                json!({"scope":"all"}),
                            ));
                        }
                    }
                }
                if self.full_is_running() {
                    let enabled = self.supports_scan("scan.stop") && !self.cancel_requested;
                    if ui
                        .add_enabled(enabled, egui::Button::new("Остановить фоновую проверку"))
                        .clicked()
                    {
                        return Some(Action::Run(
                            "antivirus".into(),
                            "scan.stop".into(),
                            self.full_scan
                                .as_ref()
                                .and_then(|scan| scan.id.as_ref())
                                .map_or_else(|| json!({}), |id| json!({"id": id})),
                        ));
                    }
                }
                if matches!(self.phase, Phase::Running) && !self.supports_scan("scan.file") {
                    ui.colored_label(AMBER, "Антивирусный модуль сейчас недоступен.");
                }
                None
            })
            .inner
    }

    fn show_results(&mut self, ui: &mut egui::Ui) {
        let open_findings = theme::card()
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.heading("Ход и результат");
                ui.strong("Выбранные файлы и папки");
                let mut flagged = 0;
                match &self.file_scan {
                    FileScan::Idle => {
                        ui.colored_label(MUTED, "Проверка ещё не запускалась.");
                    }
                    FileScan::Pending => {
                        show_pending(ui, "Проверка выполняется");
                    }
                    FileScan::Result(snapshot) => {
                        flagged += snapshot.flagged;
                        show_snapshot(ui, snapshot);
                    }
                    FileScan::NoReport => {
                        theme::status(ui, "Итоговые счётчики недоступны", AMBER);
                        ui.label("Установите окно и антивирусный модуль из одного выпуска AVScan.");
                    }
                    FileScan::Failed(error) => {
                        theme::status(ui, "Не удалось получить результат", RED);
                        ui.label(error);
                    }
                }
                ui.separator();
                ui.strong("Фоновая проверка");
                if self.full_requested {
                    show_pending(ui, "Запуск проверки");
                } else if let Some(snapshot) = &self.full_scan {
                    flagged += snapshot.flagged;
                    if self.cancel_requested && snapshot.state == ScanState::Running {
                        show_pending(ui, "Остановка запрошена");
                    } else {
                        show_snapshot(ui, snapshot);
                    }
                } else {
                    ui.colored_label(MUTED, "Проверка ещё не запускалась.");
                }
                flagged != 0 && !self.findings.is_empty() && ui.button("Открыть находки").clicked()
            })
            .inner;
        if open_findings {
            self.tab = Tab::Findings;
        }
    }

    fn commands_of(&self, id: &str) -> Vec<String> {
        match self.modules.iter().find(|row| row.id == id) {
            Some(row) => row.commands.clone(),
            None => Vec::new(),
        }
    }

    fn selected_finding(&self) -> Option<&Finding> {
        let seq = self.selected?;
        self.findings.iter().find(|finding| finding.seq == seq)
    }

    fn draw_status(&self, ui: &mut egui::Ui) -> Option<Action> {
        match &self.phase {
            Phase::Starting => {
                ui.label("Запуск оркестратора…");
                None
            }
            Phase::Running => {
                ui.label(self.running_text());
                if ui.button("Остановить").clicked() {
                    Some(Action::Stop)
                } else {
                    None
                }
            }
            Phase::Stopping => {
                ui.label("Остановка модулей…");
                None
            }
            Phase::Stopped => {
                ui.label("AVScan остановлен.");
                start_button(ui)
            }
            Phase::Failed(text) => {
                ui.colored_label(RED, text.as_str());
                start_button(ui)
            }
        }
    }

    fn draw_modules_tab(&self, ui: &mut egui::Ui) -> Option<Action> {
        ui.heading("Модули");
        if self.modules.is_empty() {
            ui.label(text::NO_MODULES);
            return None;
        }
        let mut action = None;
        for row in &self.modules {
            theme::card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.strong(&row.id);
                    theme::status(ui, state_text(&row.state), state_color(&row.state));
                    let connected = matches!(self.phase, Phase::Running);
                    let can_start = connected && matches!(row.state.as_str(), "failed" | "stopped");
                    let can_stop = connected
                        && matches!(row.state.as_str(), "running" | "starting" | "restarting");
                    if ui
                        .add_enabled(can_start, egui::Button::new("Запустить"))
                        .clicked()
                    {
                        action = Some(Action::Module(row.id.clone(), "start"));
                    }
                    if ui
                        .add_enabled(can_stop, egui::Button::new("Остановить"))
                        .clicked()
                    {
                        action = Some(Action::Module(row.id.clone(), "stop"));
                    }
                });
                if let Some(error) = &row.error {
                    ui.colored_label(RED, error);
                }
                if !row.commands.is_empty() {
                    ui.colored_label(MUTED, row.commands.join("  ·  "));
                }
            });
        }
        egui::CollapsingHeader::new("Журнал оркестратора").show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("orchestrator_log")
                .max_height(280.0)
                .stick_to_bottom(true)
                .show(ui, |ui| ui.monospace(&self.log));
        });
        action
    }

    fn draw_check(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        let mut action = None;
        if ui.available_width() >= 820.0 {
            ui.columns(2, |columns| {
                action = self.show_scan_actions(&mut columns[0]);
                self.show_results(&mut columns[1]);
            });
        } else {
            action = self.show_scan_actions(ui);
            self.show_results(ui);
        }
        if !self.modules.is_empty() {
            let advanced = egui::CollapsingHeader::new("Команды модулей")
                .show(ui, |ui| self.draw_advanced(ui));
            action = advanced.body_returned.flatten().or(action);
        }
        if let Some((ok, message)) = &self.note {
            ui.colored_label(if *ok { MUTED } else { RED }, message);
        }
        if let Some(result) = &self.module_result {
            if let Some(state) = result["state"].as_str() {
                let (label, color) = match state {
                    "running" => ("Проверка идёт", BLUE),
                    "stopped" => ("Проверка остановлена", MUTED),
                    "incomplete" => ("Проверка прервана", RED),
                    "captured" => ("Эталон сохранён", GREEN),
                    "verified" => ("Совпадает с эталоном", GREEN),
                    "differences" => ("Есть отличия от эталона", AMBER),
                    "restored" => ("Пробное восстановление завершено", GREEN),
                    "watching" => ("Наблюдение включено", GREEN),
                    "unwatched" => ("Наблюдение выключено", MUTED),
                    "collected" => ("Журналы прочитаны", GREEN),
                    "partial" => ("Журналы прочитаны частично", AMBER),
                    "canceling" => ("Запрошена остановка", MUTED),
                    "idle" => ("Активной операции нет", MUTED),
                    _ => (state, MUTED),
                };
                ui.colored_label(color, label);
            }
            for (key, label) in [
                ("checked", "Файлов обработано"),
                ("reused_files", "Файлов из сохранённого прогресса"),
                ("added", "Добавлено"),
                ("changed", "Изменено"),
                ("missing", "Отсутствует"),
                ("records", "Событий прочитано"),
                ("skipped_links", "Пропущено ссылок и специальных файлов"),
            ] {
                if let Some(count) = result[key].as_u64() {
                    ui.label(format!("{label} — {count}"));
                }
            }
            if let Some(destination) = result["destination"].as_str() {
                ui.label("Папка пробного восстановления");
                ui.add(egui::Label::new(destination).selectable(true));
            }
            egui::CollapsingHeader::new("Подробности результата").show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(240.0)
                    .show(ui, |ui| {
                        ui.monospace(serde_json::to_string_pretty(result).unwrap_or_default())
                    });
            });
        }
        action
    }

    fn draw_advanced(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        self.form.sync(&self.modules);
        let ids: Vec<String> = self.modules.iter().map(|row| row.id.clone()).collect();
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_label(text::MODULE)
                .selected_text(self.form.module.as_str())
                .show_ui(ui, |ui| {
                    for id in &ids {
                        ui.selectable_value(&mut self.form.module, id.clone(), id.as_str());
                    }
                });
            self.form.sync(&self.modules);
            let mut commands = self.commands_of(&self.form.module);
            if commands
                .iter()
                .any(|name| name == "backup.catalog_background")
            {
                commands
                    .retain(|name| !matches!(name.as_str(), "backup.catalog" | "backup.verify"));
                if matches!(
                    self.form.command.as_str(),
                    "backup.catalog" | "backup.verify"
                ) {
                    self.form.command.push_str("_background");
                }
            }
            egui::ComboBox::from_label(text::COMMAND)
                .selected_text(self.form.command.as_str())
                .show_ui(ui, |ui| {
                    for name in &commands {
                        if ui
                            .selectable_value(&mut self.form.command, name.clone(), name)
                            .changed()
                        {
                            self.form.arg_name = default_arg(name).to_string();
                        }
                    }
                });
        });
        let antivirus = self.form.module == "antivirus";
        let selected_scan =
            antivirus && matches!(self.form.command.as_str(), "scan.file" | "scan.full");
        let command = self.form.command.as_str();
        let selects_directory = matches!(
            command,
            "integrity.baseline"
                | "integrity.check"
                | "integrity.watch"
                | "backup.catalog"
                | "backup.verify"
                | "backup.restore_sample"
                | "backup.catalog_background"
                | "backup.verify_background"
        );
        let cancel = matches!(
            command,
            "integrity.cancel" | "backup.cancel" | "winlog.cancel"
        );
        let no_args = cancel
            || matches!(
                command,
                "scan.stop"
                    | "scan.status"
                    | "integrity.unwatch"
                    | "winlog.collect"
                    | "backup.status"
            );
        if !selected_scan && !no_args && !selects_directory {
            ui.horizontal_wrapped(|ui| {
                ui.label(text::ARG_NAME);
                ui.text_edit_singleline(&mut self.form.arg_name);
            });
        }
        if selects_directory {
            let label = ui.label("Абсолютный путь к одной разрешённой папке");
            ui.add(egui::TextEdit::singleline(&mut self.form.paths))
                .labelled_by(label.id);
            if matches!(
                command,
                "integrity.baseline" | "backup.catalog" | "backup.catalog_background"
            ) {
                ui.small("Создавайте эталон только из проверенной копии данных.");
            }
        } else if !no_args {
            let label = ui.label(text::PATHS);
            ui.add(egui::TextEdit::multiline(&mut self.form.paths).desired_rows(2))
                .labelled_by(label.id);
        }
        let args = if selected_scan {
            if self.form.command == "scan.full" {
                ui.small("Здесь проверяются выбранные пути. Для всех папок выберите соответствующую область выше.");
            }
            match selected_scan_args(&self.form.paths) {
                Ok(mut args) => {
                    if self.form.command == "scan.full" {
                        args["scope"] = json!("selected");
                    }
                    Some(args)
                }
                Err(error) => {
                    ui.colored_label(MUTED, error);
                    None
                }
            }
        } else if no_args {
            Some(json!({}))
        } else if selects_directory {
            match selected_scan_args(&self.form.paths) {
                Ok(args)
                    if args["paths"]
                        .as_array()
                        .is_some_and(|paths| paths.len() == 1) =>
                {
                    Some(args)
                }
                _ => None,
            }
        } else {
            Some(self.form.args())
        };
        let ready = matches!(self.phase, Phase::Running)
            && (self.running == 0 || cancel)
            && !self.form.command.is_empty()
            && args.is_some();
        let mut action = None;
        ui.horizontal_wrapped(|ui| {
            let clicked = ui
                .add_enabled(ready, egui::Button::new(text::SEND))
                .clicked();
            if let (true, Some(args)) = (clicked, args) {
                action = Some(Action::Run(
                    self.form.module.clone(),
                    self.form.command.clone(),
                    args,
                ));
            }
            if self.running > 0 {
                show_pending(ui, text::WAITING);
            }
        });
        action
    }

    fn draw_filter(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            let current = match self.filter.severity {
                Some(level) => level.label(),
                None => text::ALL,
            };
            let combo = egui::ComboBox::from_label(text::LEVEL);
            let combo = combo.selected_text(current);
            combo.show_ui(ui, |ui| {
                ui.selectable_value(&mut self.filter.severity, None, text::ALL);
                for level in Severity::ALL {
                    ui.selectable_value(&mut self.filter.severity, Some(level), level.label());
                }
            });
            let mut sources: Vec<String> = Vec::new();
            for finding in &self.findings {
                sources.push(finding.source.clone());
            }
            sources.sort();
            sources.dedup();
            let source = if self.filter.source.is_empty() {
                text::ALL
            } else {
                self.filter.source.as_str()
            };
            let combo = egui::ComboBox::from_label(text::MODULE);
            let combo = combo.selected_text(source);
            combo.show_ui(ui, |ui| {
                ui.selectable_value(&mut self.filter.source, String::new(), text::ALL);
                for name in &sources {
                    ui.selectable_value(&mut self.filter.source, name.clone(), name.as_str());
                }
            });
            ui.label(text::SEARCH);
            ui.text_edit_singleline(&mut self.filter.text);
            if ui.button(text::CLEAR).clicked() {
                self.findings.clear();
                self.selected = None;
            }
        });
    }

    fn draw_findings(&mut self, ui: &mut egui::Ui) {
        self.draw_filter(ui);
        ui.small(text::FINDINGS_NOTE);
        let mut rows: Vec<&Finding> = Vec::new();
        for finding in self.findings.iter().rev() {
            if self.filter.accepts(finding) {
                rows.push(finding);
            }
        }
        let shown = rows.len();
        let total = self.findings.len();
        let count = format!("{}: {shown} / {total}", text::SHOWN);
        ui.label(count);
        if rows.is_empty() {
            let empty = self.findings.is_empty();
            let note = if empty {
                text::NO_FINDINGS
            } else {
                text::NO_MATCH
            };
            ui.label(note);
        }
        let mut clicked = None;
        let area = egui::ScrollArea::vertical();
        let area = area.max_height(280.0).auto_shrink([false, false]);
        area.show(ui, |ui| {
            let grid = egui::Grid::new("findings").striped(true);
            grid.show(ui, |ui| {
                for title in [text::LEVEL, text::MODULE, text::RULE, text::MESSAGE] {
                    ui.strong(title);
                }
                ui.end_row();
                for finding in &rows {
                    let level = egui::RichText::new(finding.severity.label());
                    let level = level.color(severity_color(finding.severity));
                    let chosen = self.selected == Some(finding.seq);
                    if ui.selectable_label(chosen, level).clicked() {
                        clicked = Some(finding.seq);
                    }
                    ui.label(finding.source.as_str());
                    ui.label(finding.rule.as_str());
                    ui.label(finding.message.as_str());
                    ui.end_row();
                }
            });
        });
        if clicked.is_some() {
            self.selected = clicked;
        }
        if let Some(finding) = self.selected_finding() {
            ui.separator();
            ui.label(text::DETAILS);
            let pretty = serde_json::to_string_pretty(&finding.data);
            ui.monospace(pretty.unwrap_or_default());
        }
    }

    fn refresh_history(&mut self) {
        if self.history_loading {
            return;
        }
        if let Some(worker) = &self.worker {
            self.history_loading = true;
            worker.send(Command::ScanHistory);
        }
    }

    fn draw_scan_history(&mut self, ui: &mut egui::Ui) {
        let connected = matches!(self.phase, Phase::Running) && self.worker.is_some();
        theme::card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.heading("История проверок");
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        connected && !self.history_loading,
                        egui::Button::new("Обновить"),
                    )
                    .clicked()
                {
                    self.refresh_history();
                }
                let has_records = self
                    .scan_history
                    .as_ref()
                    .is_some_and(|page| !page.scans.is_empty());
                if ui
                    .add_enabled(
                        connected && has_records && !self.exporting,
                        theme::primary("Экспорт JSON"),
                    )
                    .clicked()
                {
                    if let Some(worker) = &self.worker {
                        self.exporting = true;
                        self.export_status = None;
                        worker.send(Command::ExportHistory);
                    }
                }
                if self.history_loading || self.exporting {
                    ui.spinner();
                }
            });
            if let Some(result) = &self.export_status {
                match result {
                    Ok(path) => {
                        ui.colored_label(GREEN, "История сохранена");
                        ui.add(
                            egui::Label::new(path.to_string_lossy())
                                .wrap()
                                .selectable(true),
                        );
                    }
                    Err(error) => {
                        ui.colored_label(RED, format!("Не удалось сохранить экспорт: {error}"));
                    }
                }
            }
            if let Some(error) = &self.history_error {
                ui.colored_label(RED, format!("Не удалось обновить историю: {error}"));
            }
            let Some(page) = &self.scan_history else {
                if !connected {
                    ui.colored_label(MUTED, "История загрузится при подключении к оркестратору.");
                }
                return;
            };
            if page.warning {
                ui.colored_label(AMBER, "Часть истории не удалось сохранить или прочитать.");
            }
            ui.small(format!(
                "Записей: {}. Хранятся последние {} проверок.",
                page.scans.len(),
                page.limit
            ));
            if page.scans.is_empty() {
                ui.colored_label(MUTED, "Завершённых проверок пока нет.");
            }
            for entry in &page.scans {
                let method = if entry.command == "scan.full" {
                    "Фоновая"
                } else {
                    "Обычная"
                };
                let result = scan_status(&entry.snapshot).0;
                let date = entry.started_at.trim_end_matches('Z').replace('T', " ");
                let label = format!("{date} UTC  ·  {method}  ·  {result}");
                egui::CollapsingHeader::new(label)
                    .id_salt(&entry.id)
                    .show(ui, |ui| {
                        let scope = if entry.all_roots {
                            "Все разрешённые папки"
                        } else {
                            "Выбранные пути"
                        };
                        ui.strong(format!("{scope} ({})", entry.path_count));
                        for path in &entry.paths {
                            ui.add(egui::Label::new(path).wrap().selectable(true));
                        }
                        let omitted = entry.path_count.saturating_sub(entry.paths.len() as u64);
                        if omitted > 0 {
                            ui.small(format!("Путей без сохранённого имени: {omitted}"));
                        }
                        show_snapshot(ui, &entry.snapshot);
                    });
            }
        });
    }

    fn draw_tabs(&mut self, ui: &mut egui::Ui) {
        let findings = format!("{} ({})", text::TAB_FINDINGS, self.findings.len());
        let previous = self.tab;
        ui.horizontal_wrapped(|ui| {
            for (tab, label) in [
                (Tab::Check, text::TAB_CHECK),
                (Tab::History, "История"),
                (Tab::Findings, findings.as_str()),
                (Tab::Modules, text::TAB_MODULES),
            ] {
                let text = egui::RichText::new(label).strong();
                let text = if self.tab == tab {
                    text.color(ACCENT)
                } else {
                    text
                };
                ui.selectable_value(&mut self.tab, tab, text);
            }
        });
        if self.tab == Tab::History && previous != self.tab {
            self.refresh_history();
        }
    }

    fn draw(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        let mut action = None;
        theme::card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new("AVScan").size(30.0).strong());
                ui.colored_label(MUTED, "Локальные проверки");
            });
            ui.horizontal_wrapped(|ui| action = self.draw_status(ui));
            if let Some(message) = &self.message {
                ui.colored_label(RED, message);
            }
            if !self.stream.is_empty() && self.stream != text::STREAM_OK {
                ui.colored_label(AMBER, &self.stream);
            }
        });
        self.draw_tabs(ui);
        ui.separator();
        let next = egui::ScrollArea::vertical()
            .id_salt("workspace")
            .show(ui, |ui| match self.tab {
                Tab::Modules => self.draw_modules_tab(ui),
                Tab::Check => self.draw_check(ui),
                Tab::History => {
                    self.draw_scan_history(ui);
                    None
                }
                Tab::Findings => {
                    theme::card().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.heading("Находки");
                        self.draw_findings(ui);
                    });
                    None
                }
            })
            .inner;
        next.or(action)
    }
}

fn show_pending(ui: &mut egui::Ui, label: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.spinner();
        ui.label(label);
    });
}

fn scan_status(scan: &ScanSnapshot) -> (&'static str, egui::Color32) {
    match scan.state {
        ScanState::Running => ("Проверка выполняется", BLUE),
        ScanState::Stopped => ("Проверка остановлена", AMBER),
        ScanState::Failed => ("Проверка прервана ошибкой", RED),
        ScanState::Finished if scan.scanned == 0 && scan.errors > 0 => {
            ("Не удалось полностью проверить ни одного файла", RED)
        }
        ScanState::Finished if scan.partial => ("Проверка завершена частично", AMBER),
        ScanState::Finished => ("Проверка завершена", BLUE),
    }
}

fn show_snapshot(ui: &mut egui::Ui, scan: &ScanSnapshot) {
    let (label, color) = scan_status(scan);
    if scan.state == ScanState::Running {
        show_pending(ui, label);
    } else {
        theme::status(ui, label, color);
    }
    ui.horizontal_wrapped(|ui| {
        for (label, value, color) in [
            ("Проверено", scan.scanned, BLUE),
            (
                "С находками",
                scan.flagged,
                if scan.flagged > 0 { RED } else { MUTED },
            ),
            (
                "Пропущено",
                scan.skipped,
                if scan.skipped > 0 { AMBER } else { MUTED },
            ),
            (
                "Ошибки",
                scan.errors,
                if scan.errors > 0 { RED } else { MUTED },
            ),
        ] {
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new(value.to_string())
                        .size(23.0)
                        .strong()
                        .color(color),
                );
                ui.small(label);
            });
        }
    });
    ui.small(format!("Длительность {:.0} с", scan.seconds));
    if scan.truncated {
        ui.colored_label(
            AMBER,
            "Достигнут лимит файлов. Запустите фоновую проверку этой области.",
        );
    }
}

fn start_button(ui: &mut egui::Ui) -> Option<Action> {
    if ui.button("Запустить").clicked() {
        Some(Action::Start)
    } else {
        None
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.pump();
        self.handle_tray(&ctx);
        self.handle_close(&ctx);
        let mut action = None;
        egui::CentralPanel::default().show(ui, |ui| {
            action = self.draw(ui);
        });
        match action {
            Some(Action::Start) => self.start(),
            Some(Action::Stop) => self.stop(false),
            Some(Action::Module(id, verb)) => self.module_action(id, verb),
            Some(Action::Run(module, name, args)) => self.run_command(module, name, args),
            None => {}
        }
        ctx.request_repaint_after(Duration::from_millis(500));
    }
}

impl Drop for App {
    fn drop(&mut self) {
        if let Some(worker) = &self.worker {
            worker.send(Command::Stop);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_have_russian_names() {
        assert_eq!(state_text("running"), "работает");
        assert_eq!(state_text("failed"), "ошибка");
        assert_eq!(state_text("something"), "something");
    }

    #[test]
    fn states_have_colors() {
        assert_eq!(state_color("running"), GREEN);
        assert_eq!(state_color("failed"), RED);
        assert_eq!(state_color("starting"), AMBER);
    }

    #[test]
    fn levels_have_different_colors() {
        let mut colors = Vec::new();
        for level in Severity::ALL {
            colors.push(severity_color(level));
        }
        colors.dedup();
        assert_eq!(colors.len(), 4);
    }

    #[test]
    fn only_running_modules_are_counted() {
        let row = |state: &str| ModuleRow {
            id: "m".to_string(),
            state: state.to_string(),
            error: None,
            commands: Vec::new(),
            scan_roots: None,
        };
        let list = [row("running"), row("failed"), row("running")];
        assert_eq!(running_count(&list), 2);
    }

    #[test]
    fn a_partial_result_draws_the_status_and_final_counters() {
        let snapshot = ScanSnapshot::from_data(&json!({
            "state": "finished", "scanned": 7, "flagged": 2, "skipped": 3,
            "errors": 1, "seconds": 0, "partial": true
        }))
        .unwrap();
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut frame = ctx.run_ui(egui::RawInput::default(), |ui| show_snapshot(ui, &snapshot));
        frame.textures_delta.clear();
        let labels: Vec<&str> = frame
            .shapes
            .iter()
            .filter_map(|element| match &element.shape {
                egui::Shape::Text(text) => Some(text.galley.text()),
                _ => None,
            })
            .collect();
        for expected in [
            "Проверка завершена частично",
            "Проверено",
            "7",
            "Пропущено",
            "3",
            "Ошибки",
        ] {
            assert!(labels.contains(&expected), "missing {expected}: {labels:?}");
        }
    }
}
