//! The window: state of the orchestrator, the table of modules, the command form, the findings
//! and the log.

mod stage2;

use crate::api::ModuleRow;
use crate::events::BusEvent;
use crate::findings::{self, Filter, Finding, ScanSnapshot, ScanState, Severity};
use crate::form::{default_arg, selected_scan_args, Form};
use crate::history::HistoryPage;
use crate::settings::Settings;
use crate::tasks::{self, Input, Task};
use crate::text;
use crate::theme::{self, ACCENT, AMBER, BLUE, GREEN, MUTED, ORANGE, RED};
use crate::tray::{Tray, TrayAction};
use crate::worker::{Command, Done, Event, Request, Worker};

use avscan_launcher as launcher;
use eframe::egui;
use serde_json::{json, Value};
use std::collections::HashMap;
#[cfg(windows)]
use std::path::Path;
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
    #[cfg(windows)]
    Pick(Task, bool),
    #[cfg(windows)]
    PickOsvDirectory,
    #[cfg(windows)]
    PickCapture,
    RepeatCapture,
    AnalyzeRecoveredCapture(String),
    DeleteRecoveredCapture(String),
    CancelCapture,
    #[cfg(windows)]
    ExportWindows,
    Run(String, String, Value),
}

pub struct App {
    stage2: stage2::StageTwo,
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
    task: Task,
    settings: Settings,
    settings_error: Option<String>,
    osv_preparation: Option<Value>,
    osv_prepare_error: Option<String>,
    task_paths: HashMap<Task, String>,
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
    module_results: HashMap<String, Result<Option<Value>, String>>,
    pending_module: Option<String>,
    backup_event: Option<Value>,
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
        let mut app = Self::initial(ctx, args);
        app.tray = Tray::new();
        app.start();
        app
    }

    fn initial(ctx: egui::Context, args: Vec<String>) -> Self {
        Self {
            stage2: stage2::StageTwo::default(),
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
            task: Task::default(),
            settings: Settings::default(),
            settings_error: None,
            osv_preparation: None,
            osv_prepare_error: None,
            task_paths: HashMap::new(),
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
            module_results: HashMap::new(),
            pending_module: None,
            backup_event: None,
            findings: Vec::new(),
            next_seq: 0,
            filter: Filter::default(),
            selected: None,
            file_scan: FileScan::Idle,
            full_scan: None,
            full_requested: false,
            cancel_requested: false,
            stream: String::new(),
            tray: None,
            tooltip: String::new(),
        }
    }

    fn start(&mut self) {
        self.stage2 = stage2::StageTwo::default();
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
        self.module_results.clear();
        self.pending_module = None;
        self.backup_event = None;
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
                    "scan.full" | "scan.retry" => {
                        self.full_requested = true;
                        self.file_scan = FileScan::Idle;
                    }
                    "scan.stop" => self.cancel_requested = true,
                    _ => {}
                }
            }
            if command == "vuln.prepare_osv" {
                self.osv_preparation = None;
                self.osv_prepare_error = None;
            } else if !matches!(
                command.as_str(),
                "backup.status"
                    | "backup.cancel"
                    | "vuln.osv_status"
                    | "proc.baseline_status"
                    | "integrity.profiles"
            ) {
                self.module_results.remove(&module_id);
            }
            self.pending_module = Some(module_id.clone());
            let request = Request {
                module_id,
                command,
                args,
            };
            worker.send(Command::Run(request));
            self.running += 1;
            self.note = None;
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
        if event.source == "log_hunter"
            && event.topic == "log_hunter.ioc"
            && event.data["finding_id"].is_string()
            && !self.stage2.add_windows_finding(event.data.clone())
        {
            return;
        }
        if event.source == "integrity_monitor"
            && event.topic == "integrity_monitor.report"
            && update_scan
            && event.data.get("background") == Some(&Value::Bool(true))
        {
            if let Some(name) = event.data["profile"].as_str() {
                self.stage2
                    .profile_updates
                    .insert(name.into(), event.data.clone());
            }
        }
        if update_scan {
            if let Some(snapshot) = ScanSnapshot::from_event(event) {
                if snapshot.state != ScanState::Running {
                    self.cancel_requested = false;
                }
                if snapshot.state == ScanState::Running {
                    self.file_scan = FileScan::Idle;
                }
                self.full_scan = Some(snapshot);
            }
            if event.source == "vuln_scanner"
                && event.topic == "vuln_scanner.osv_progress"
                && self
                    .settings
                    .osv_directory
                    .as_ref()
                    .is_some_and(|path| json!(path) == event.data["directory"])
            {
                self.osv_preparation = Some(event.data.clone());
            }
            if event.source == "backup_verifier"
                && event.topic == "backup_verifier.report"
                && event.data.get("job_id").is_some()
            {
                if let Some(Ok(Some(current))) = self.module_results.get_mut("backup_verifier") {
                    if newer_backup_result(&event.data, current) {
                        *current = event.data.clone();
                    }
                }
                self.backup_event = Some(event.data.clone());
            }
            if event.source == "windows_event_adapter"
                && event.topic == "windows_event_adapter.report"
                && self.pending_module.as_deref() != Some("windows_event_adapter")
            {
                self.module_results
                    .insert(event.source.clone(), Ok(Some(event.data.clone())));
            }
        }

        self.next_seq += 1;
        if let Some(finding) = findings::finding_from(event, self.next_seq) {
            findings::push_finding(&mut self.findings, finding);
        }
    }

    fn finish_command(&mut self, done: Done) {
        self.running = self.running.saturating_sub(1);
        if self.pending_module.as_deref() == Some(&done.module_id) {
            self.pending_module = None;
        }
        let mut result = done.result;
        if let Ok(Some(report)) = &result {
            if done.module_id == "proc_scanner" && report["baseline"].is_object() {
                self.stage2.process_versions = Some(report["baseline"].clone());
            } else if done.module_id == "proc_scanner" && report["versions"].is_array() {
                self.stage2.process_versions = Some(report.clone());
                if done.command == "proc.baseline_status" {
                    return;
                }
            }
            if report["profiles"].is_array() && done.module_id == "integrity_monitor" {
                self.stage2.profiles = Some(report.clone());
                if matches!(
                    done.command.as_str(),
                    "integrity.profile_rollback"
                        | "integrity.profile_commit"
                        | "integrity.profile_unwatch"
                ) {
                    self.clear_profile_result();
                    self.refresh_profile_form(done.command != "integrity.profile_unwatch");
                }
                if done.command == "integrity.profiles" {
                    return;
                }
            }
        }
        if done.module_id == "vuln_scanner"
            && matches!(
                done.command.as_str(),
                "vuln.prepare_osv" | "vuln.osv_status"
            )
        {
            match result {
                Err(error) => self.osv_prepare_error = Some(error),
                Ok(Some(status))
                    if self.osv_preparation.is_none() || done.command == "vuln.osv_status" =>
                {
                    self.osv_preparation = Some(status);
                }
                _ => {}
            }
            return;
        }
        if done.module_id == "antivirus" {
            match done.command.as_str() {
                "scan.file" => {
                    self.file_scan = match result {
                        Ok(data) => data
                            .as_ref()
                            .and_then(ScanSnapshot::from_data)
                            .map_or(FileScan::NoReport, FileScan::Result),
                        Err(error) => FileScan::Failed(error),
                    };
                    return;
                }
                "scan.full" | "scan.retry" => {
                    self.full_requested = false;
                    if let Ok(Some(report)) = &result {
                        if let Some(accepted) = ScanSnapshot::from_data(report) {
                            if !self
                                .full_scan
                                .as_ref()
                                .is_some_and(|latest| latest.id == accepted.id)
                            {
                                self.full_scan = Some(accepted);
                            }
                        }
                    }
                }
                "scan.stop" if result.is_err() => self.cancel_requested = false,
                _ => {}
            }
        }
        if done.module_id == "backup_verifier" {
            if done.command == "backup.cancel" {
                if let (Ok(Some(reply)), Some(Ok(Some(previous)))) =
                    (&mut result, self.module_results.get("backup_verifier"))
                {
                    if reply["state"] == "canceling" {
                        reply["job_id"] = previous["job_id"].clone();
                    }
                }
            }
            if let (Ok(Some(reply)), Some(event)) = (&mut result, &self.backup_event) {
                if newer_backup_result(event, reply) {
                    *reply = event.clone();
                }
            }
        }
        let detail = result.as_ref().err().map_or(text::DONE_OK, String::as_str);
        self.note = Some((
            result.is_ok(),
            format!("{}, {}: {detail}", done.module_id, done.command),
        ));
        self.module_results.insert(done.module_id, result);
    }

    fn apply(&mut self, event: Event) {
        match event {
            Event::Starting => {}
            Event::SettingsLoaded(result) => match result {
                Ok(settings) => self.settings = settings,
                Err(error) => self.settings_error = Some(error),
            },
            Event::SettingsSaved(result) => self.settings_error = result.err(),
            Event::OsvPreparation(report) => {
                if self
                    .settings
                    .osv_directory
                    .as_ref()
                    .is_some_and(|path| json!(path) == report["directory"])
                {
                    let already_finished = self.osv_preparation.as_ref().is_some_and(|current| {
                        current["state"] == "prepared"
                            && report["state"] == "running"
                            && report["checked"].is_null()
                    });
                    if !already_finished {
                        self.osv_preparation = Some(report);
                    }
                }
            }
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
            Event::WindowsFindings(list) => {
                for data in list {
                    self.take_event(
                        &BusEvent {
                            source: "log_hunter".into(),
                            topic: "log_hunter.ioc".into(),
                            data,
                        },
                        false,
                    );
                }
            }
            Event::BackupStatus(status) => {
                if status["state"] != "idle"
                    && self.pending_module.as_deref() != Some("backup_verifier")
                {
                    let current = self
                        .module_results
                        .entry("backup_verifier".into())
                        .or_insert(Ok(None));
                    if !matches!(current, Ok(Some(existing)) if !newer_backup_result(&status, existing))
                    {
                        *current = Ok(Some(status));
                    }
                }
            }
            Event::ProcessVersions(versions) => self.stage2.process_versions = Some(versions),
            Event::IntegrityProfiles(profiles) => self.stage2.profiles = Some(profiles),
            Event::WindowsExport(result) => {
                self.stage2.export_running = false;
                self.stage2.export = Some(result);
            }
            Event::CaptureProgress(status) => self.stage2.capture = Some(Ok(status)),
            Event::CaptureRecovery(Ok(copies)) => {
                self.stage2.recovered_captures = copies;
                self.stage2.recovery_error = None;
            }
            Event::CaptureRecovery(Err(error)) => self.stage2.recovery_error = Some(error),
            Event::CaptureDone(result, available) => {
                self.stage2.capture_running = false;
                self.stage2.capture_available = available;
                self.stage2.capture_canceling = false;
                self.stage2.capture = Some(result);
            }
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

    fn command_available(&self, module: &str, command: &str) -> bool {
        matches!(self.phase, Phase::Running)
            && self.modules.iter().any(|row| {
                row.id == module
                    && row.state == "running"
                    && row.commands.iter().any(|name| name == command)
            })
    }

    fn supports_scan(&self, command: &str) -> bool {
        self.command_available("antivirus", command)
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
                        #[cfg(windows)]
                        if let Some(action) = pick_buttons(ui, Task::Antivirus) {
                            return Some(action);
                        }
                        let label = ui.label("Выбранные пути");
                        ui.add(
                            egui::TextEdit::multiline(&mut self.scan_paths)
                                .desired_width(f32::INFINITY)
                                .desired_rows(3)
                                .hint_text("Выберите файлы или вставьте пути по одному в строке"),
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
                            if !self.scan_paths.trim().is_empty() {
                                ui.colored_label(AMBER, error);
                            }
                            ui.add_enabled(false, theme::primary("Проверить выбранное"));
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
        theme::card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.heading("Результат проверки");
            let mut flagged = 0;
            if self.full_requested {
                show_pending(ui, "Запуск проверки");
            } else if let Some(snapshot) = self
                .full_scan
                .as_ref()
                .filter(|_| matches!(self.file_scan, FileScan::Idle))
            {
                flagged = snapshot.flagged;
                if self.cancel_requested && snapshot.state == ScanState::Running {
                    show_pending(ui, "Остановка запрошена");
                } else {
                    show_snapshot(ui, snapshot);
                }
            } else {
                match &self.file_scan {
                    FileScan::Idle => {
                        ui.colored_label(MUTED, "Здесь появится результат после запуска проверки.");
                    }
                    FileScan::Pending => show_pending(ui, "Проверка выполняется"),
                    FileScan::Result(snapshot) => {
                        flagged = snapshot.flagged;
                        show_snapshot(ui, snapshot);
                    }
                    FileScan::NoReport => {
                        theme::status(ui, "Итоговые счётчики недоступны", AMBER);
                    }
                    FileScan::Failed(error) => show_error(ui, error),
                }
            }
            if let Some(Err(error)) = self.module_results.get("antivirus") {
                show_error(ui, error);
            }
            ui.horizontal_wrapped(|ui| {
                if flagged > 0 && ui.button("Открыть находки").clicked() {
                    self.open_findings(Task::Antivirus);
                }
                if (self.full_scan.is_some() || matches!(self.file_scan, FileScan::Result(_)))
                    && ui.button("История проверок").clicked()
                {
                    self.tab = Tab::History;
                    self.refresh_history();
                }
            });
        });
    }

    fn open_findings(&mut self, task: Task) {
        self.filter = Filter {
            source: if task == Task::WindowsLogs {
                "log_hunter"
            } else {
                task.module()
            }
            .to_string(),
            text: if task == Task::WindowsLogs {
                "windows.".into()
            } else {
                String::new()
            },
            ..Filter::default()
        };
        self.selected = None;
        self.tab = Tab::Findings;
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
                ui.label("Подготовка AVScan…");
                None
            }
            Phase::Running => {
                ui.label(self.running_text());
                if self.tab == Tab::Modules && ui.button("Остановить AVScan").clicked() {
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
                    if let Some(task) = Task::from_module(&row.id) {
                        ui.strong(task.label());
                    } else {
                        ui.strong(&row.id);
                    }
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
                    egui::CollapsingHeader::new("Технические сведения")
                        .id_salt(&row.id)
                        .show(ui, |ui| {
                            ui.monospace(&row.id);
                            ui.label(row.commands.join("  ·  "));
                        });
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
        ui.horizontal_wrapped(|ui| {
            for task in Task::ALL {
                if ui
                    .add(
                        egui::Button::selectable(self.task == task, task.label())
                            .min_size(egui::vec2(0.0, 34.0)),
                    )
                    .clicked()
                {
                    self.task = task;
                }
            }
        });
        ui.separator();
        ui.heading(self.task.label());
        ui.colored_label(MUTED, self.task.description());

        let mut action = if ui.available_width() >= 820.0 {
            ui.columns(2, |columns| {
                let action = self.draw_task_options(&mut columns[0]);
                self.draw_task_result(&mut columns[1], self.task);
                action
            })
        } else {
            let action = self.draw_task_options(ui);
            self.draw_task_result(ui, self.task);
            action
        };
        if !self.modules.is_empty() {
            let advanced =
                egui::CollapsingHeader::new("Расширенные команды модулей").show(ui, |ui| {
                    let action = self.draw_advanced(ui);
                    if let Some((ok, message)) = &self.note {
                        ui.colored_label(if *ok { MUTED } else { RED }, message);
                    }
                    if let Some(Ok(Some(report))) = self.module_results.get(&self.form.module) {
                        tasks::report(ui, report);
                    }
                    action
                });
            action = advanced.body_returned.flatten().or(action);
        }
        action
    }

    fn draw_task_options(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        let task = self.task;
        if task == Task::Antivirus {
            return self.show_scan_actions(ui);
        }
        if matches!(task, Task::Processes | Task::Integrity | Task::Network) {
            return self.draw_stage2_options(ui, task);
        }
        theme::card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let input = task.input();
            if input != Input::None {
                #[cfg(windows)]
                if let Some(action) = pick_buttons(ui, task) {
                    return Some(action);
                }
                let paths = self.task_paths.entry(task).or_default();
                let label = ui.label(if input == Input::Folder { "Путь к папке" } else { "Выбранные пути" });
                if input == Input::Folder {
                    ui.add(egui::TextEdit::singleline(paths).desired_width(f32::INFINITY).hint_text("Выберите папку или вставьте путь"))
                        .labelled_by(label.id);
                } else {
                    ui.add(egui::TextEdit::multiline(paths).desired_width(f32::INFINITY).desired_rows(3)
                        .hint_text("Выберите файлы или вставьте пути по одному в строке")).labelled_by(label.id);
                }
            }
            if task == Task::Configuration {
                let choose = egui::CollapsingHeader::new("Настройки базы OSV").show(ui, |ui| {
                    if let Some(directory) = &self.settings.osv_directory {
                        ui.add(egui::Label::new(directory.to_string_lossy()).wrap().selectable(true));
                        if ui.button("Отключить локальную базу").clicked() {
                            self.settings.osv_directory = None;
                            self.osv_preparation = None;
                            self.save_settings();
                        }
                    } else {
                        ui.label("Папка локальной базы не выбрана.");
                    }
                    #[cfg(windows)]
                    {
                        ui.button("Выбрать папку базы OSV…").clicked()
                    }
                    #[cfg(not(windows))]
                    false
                });
                #[cfg(windows)]
                if choose.body_returned == Some(true) {
                    return Some(Action::PickOsvDirectory);
                }
                #[cfg(not(windows))]
                let _ = choose;
                self.show_osv_preparation(ui);
            }
            if task == Task::Backup {
                ui.horizontal_wrapped(|ui| {
                    let label = ui.label("Максимальный размер крупного файла");
                    let response = ui.add(egui::DragValue::new(&mut self.settings.backup_large_mib)
                        .range(8..=4096).suffix(" МиБ")).labelled_by(label.id);
                    if response.changed() || response.lost_focus() {
                        self.save_settings();
                    }
                });
            }
            if matches!(task, Task::Configuration | Task::Backup) {
                if let Some(error) = &self.settings_error {
                    ui.colored_label(AMBER, format!("Не удалось сохранить или прочитать настройки: {error}"));
                }
            }
            let paths = self.task_paths.get(&task).map_or("", String::as_str);
            let args = task.args(paths);
            if let Err(error) = args {
                if !paths.trim().is_empty() {
                    ui.colored_label(AMBER, error);
                }
            }
            if !self.modules.iter().any(|row| row.id == task.module() && row.state == "running") {
                ui.colored_label(AMBER, "Проверьте состояние модуля во вкладке «Модули».");
            }
            let busy_backup = task == Task::Backup && self.module_results.get(task.module())
                .is_some_and(|result| matches!(result, Ok(Some(value)) if value["state"] == "running" || value["state"] == "canceling"));
            let mut action = None;
            ui.horizontal_wrapped(|ui| {
                for (index, (command, label)) in task.commands().iter().enumerate() {
                    let ready = self.running == 0 && !busy_backup && args.is_ok()
                        && self.command_available(task.module(), command);
                    let button = if index == 0 { theme::primary(label) } else { egui::Button::new(*label).min_size(egui::vec2(0.0, 34.0)) };
                    if ui.add_enabled(ready, button).clicked() {
                        if let Ok(value) = &args {
                            let mut value = value.clone();
                            if *command == "backup.test_background" {
                                value["large_mib"] = json!(self.settings.backup_large_mib);
                            }
                            if *command == "vuln.scan_files" {
                                if let Some(directory) = &self.settings.osv_directory {
                                    value["osv_directory"] = json!(directory);
                                }
                            }
                            action = Some(Action::Run(task.module().into(), (*command).into(), value));
                        }
                    }
                }
                if task == Task::Backup {
                    if ui.add_enabled(self.running == 0 && self.command_available(task.module(), "backup.status"), egui::Button::new("Обновить статус")).clicked() {
                        action = Some(Action::Run(task.module().into(), "backup.status".into(), json!({})));
                    }
                    if busy_backup && ui.add_enabled(self.running == 0 && self.command_available(task.module(), "backup.cancel"), egui::Button::new("Остановить сверку")).clicked() {
                        action = Some(Action::Run(task.module().into(), "backup.cancel".into(), json!({})));
                    }
                    if let Some(Ok(Some(status))) = self.module_results.get(task.module()) {
                        if let Some(job_id) = status["job_id"].as_str().filter(|_| status["resumable"] == true) {
                            if ui.add_enabled(self.running == 0 && self.command_available(task.module(), "backup.resume"), theme::primary("Продолжить сверку")).clicked() {
                                action = Some(Action::Run(task.module().into(), "backup.resume".into(), json!({"job_id": job_id})));
                            }
                        }
                    }
                }
            });
            if task == Task::WindowsLogs {
                #[cfg(windows)]
                if ui.add_enabled(!self.stage2.windows_findings.is_empty() && !self.stage2.export_running, egui::Button::new("Экспортировать находки с ключом…")).clicked() {
                    action = Some(Action::ExportWindows);
                }
                if self.stage2.export_running {
                    show_pending(ui, "Шифрование отчёта");
                }
                if let Some(result) = &self.stage2.export {
                    match result {
                        Ok(path) => { ui.label(format!("Отчёт и отдельный ключ сохранены. Отчёт — {}", path.display())); }
                        Err(error) => show_error(ui, error),
                    }
                }
                let count = self.stage2.windows_findings.len();
                ui.label(format!("Находок Windows — {count}"));
                if count > 0 && ui.button("Открыть находки Windows").clicked() {
                    self.open_findings(task);
                }
            }
            action
        }).inner
    }

    fn draw_task_result(&mut self, ui: &mut egui::Ui, task: Task) {
        if task == Task::Antivirus {
            self.show_results(ui);
            return;
        }
        theme::card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.heading("Результат");
            if task == Task::Network {
                self.draw_capture(ui);
                return;
            }
            if self.pending_module.as_deref() == Some(task.module()) {
                show_pending(ui, "Проверка выполняется");
            } else {
                match self.module_results.get(task.module()) {
                    Some(Ok(Some(result))) => {
                        match task {
                            Task::Processes => stage2::draw_process_report(ui, result),
                            Task::Integrity => stage2::draw_profile_report(ui, result),
                            _ => tasks::report(ui, result),
                        }
                        let has_findings = result["alerts"].as_u64().unwrap_or(0) > 0
                            || result["findings"].as_u64().unwrap_or(0) > 0;
                        if has_findings && ui.button("Открыть находки").clicked() {
                            self.open_findings(task);
                        }
                    }
                    Some(Ok(None)) => theme::status(ui, "Команда выполнена", GREEN),
                    Some(Err(error)) => show_error(ui, error),
                    None => {
                        ui.colored_label(MUTED, "Здесь появится результат после запуска проверки.");
                    }
                }
            }
            if task == Task::Integrity {
                self.draw_integrity_background(ui);
            }
        });
    }

    #[cfg(windows)]
    fn pick_osv_directory(&mut self, frame: &eframe::Frame) {
        let mut dialog = rfd::FileDialog::new().set_parent(frame);
        if let Some(directory) = &self.settings.osv_directory {
            dialog = dialog.set_directory(directory);
        }
        if let Some(directory) = dialog.pick_folder() {
            self.settings.osv_directory = Some(directory);
            self.osv_preparation = None;
            self.osv_prepare_error = None;
            self.save_settings();
        }
    }

    fn show_osv_preparation(&self, ui: &mut egui::Ui) {
        if let Some(error) = &self.osv_prepare_error {
            ui.colored_label(AMBER, tasks::error_hint(error).unwrap_or(error));
        }
        let Some(report) = &self.osv_preparation else {
            return;
        };
        match report["state"].as_str() {
            Some("running") => {
                let name = report["ecosystem"].as_str().unwrap_or("OSV");
                ui.label(format!("{name} — подготовка базы"));
                let checked = report["checked"].as_u64().unwrap_or_default();
                if let Some(total) = report["total"].as_u64().filter(|n| *n > 0) {
                    ui.add(
                        egui::ProgressBar::new((checked as f64 / total as f64) as f32)
                            .show_percentage(),
                    );
                } else {
                    ui.spinner();
                }
            }
            Some("prepared") => {
                theme::status(ui, "База подготовлена", GREEN);
            }
            Some("error") => {
                let error = report["message"]
                    .as_str()
                    .unwrap_or("Подготовка не завершена");
                ui.colored_label(AMBER, tasks::error_hint(error).unwrap_or(error));
            }
            _ => {}
        }
    }

    fn save_settings(&self) {
        if let Some(worker) = &self.worker {
            worker.send(Command::SaveSettings(self.settings.clone()));
        }
    }

    fn begin_capture(&mut self, command: Command) {
        if let Some(worker) = &self.worker {
            self.stage2.capture = Some(Ok(json!({"state": "running"})));
            self.stage2.capture_running = true;
            self.stage2.capture_canceling = false;
            worker.send(command);
        }
    }

    #[cfg(windows)]
    fn pick_capture(&mut self, frame: &eframe::Frame) {
        if let Some(path) = rfd::FileDialog::new()
            .set_parent(frame)
            .add_filter("Сетевой захват", &["pcap", "pcapng"])
            .pick_file()
        {
            self.begin_capture(Command::ImportCapture(path));
        }
    }

    #[cfg(windows)]
    fn export_windows(&mut self, frame: &eframe::Frame) {
        let Some(report) = rfd::FileDialog::new()
            .set_parent(frame)
            .set_title("Сохранить зашифрованный отчёт Windows")
            .set_file_name("avscan-windows.avlog.json")
            .add_filter("Отчёт AVScan", &["json"])
            .save_file()
        else {
            return;
        };
        let Some(key) = rfd::FileDialog::new()
            .set_parent(frame)
            .set_title("Сохранить отдельный файл ключа")
            .set_file_name("avscan-windows.key")
            .add_filter("Ключ AVScan", &["key"])
            .save_file()
        else {
            return;
        };
        if let Some(worker) = &self.worker {
            self.stage2.export = None;
            self.stage2.export_running = true;
            worker.send(Command::ExportWindows {
                report,
                key,
                findings: self.stage2.windows_findings.clone(),
            });
        }
    }

    #[cfg(windows)]
    fn pick_paths(&mut self, task: Task, folder: bool, frame: &eframe::Frame) {
        let roots = self
            .modules
            .iter()
            .find(|row| row.id == task.module())
            .and_then(|row| row.scan_roots.as_ref())
            .and_then(|roots| roots.first())
            .map(PathBuf::from);
        let mut dialog = rfd::FileDialog::new().set_parent(frame);
        let current = if task == Task::Antivirus {
            self.scan_paths.as_str()
        } else {
            self.task_paths.get(&task).map_or("", String::as_str)
        };
        if let Some(directory) = current
            .lines()
            .next()
            .map(Path::new)
            .and_then(|path| {
                if path.is_dir() {
                    Some(path)
                } else {
                    path.parent()
                }
            })
            .filter(|path| path.is_absolute())
            .map(Path::to_path_buf)
            .or(roots)
            .or_else(|| {
                std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("AVScan-Scan"))
            })
        {
            dialog = dialog.set_directory(directory);
        }
        let picked = if folder {
            dialog.pick_folder().map(|path| vec![path])
        } else {
            dialog.pick_files()
        };
        if let Some(paths) = picked {
            let field = if task == Task::Antivirus {
                self.scan_scope = ScopeChoice::Selected;
                &mut self.scan_paths
            } else {
                self.task_paths.entry(task).or_default()
            };
            if task.input() == Input::Folder {
                field.clear();
            }
            for path in paths {
                let path = path.to_string_lossy();
                if field.lines().any(|line| line.trim() == path) {
                    continue;
                }
                if !field.is_empty() && !field.ends_with('\n') {
                    field.push('\n');
                }
                field.push_str(&path);
            }
        }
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
                | "backup.test_background"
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

    fn draw_scan_history(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        let mut retry = None;
        let allow_retry = self.running == 0
            && !self.full_requested
            && !self.full_is_running()
            && self.supports_scan("scan.retry");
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
                        if entry.snapshot.state == ScanState::Interrupted {
                            ui.small("Счётчики сохранены до прерывания. Запустите новую проверку на вкладке «Антивирус».");
                        } else if entry.retry_paths_incomplete {
                            ui.small("Записаны пропуски, обнаруженные до завершения обхода.");
                        }
                        if entry.retry_available {
                            ui.small(format!("Сохранено пропусков: {}", entry.retry_count));
                            if ui
                                .add_enabled(
                                    allow_retry,
                                    egui::Button::new("Повторить для пропущенных объектов"),
                                )
                                .clicked()
                            {
                                retry = Some(entry.id.clone());
                            }
                        }
                    });
            }
        });
        let id = retry?;
        self.tab = Tab::Check;
        self.task = Task::Antivirus;
        Some(Action::Run(
            "antivirus".into(),
            "scan.retry".into(),
            json!({"id": id}),
        ))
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
                ui.label(egui::RichText::new("AVScan").size(28.0).strong());
                action = self.draw_status(ui);
            });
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
                Tab::History => self.draw_scan_history(ui),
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

#[cfg(windows)]
fn pick_buttons(ui: &mut egui::Ui, task: Task) -> Option<Action> {
    let mut action = None;
    ui.horizontal_wrapped(|ui| {
        if matches!(task.input(), Input::Files | Input::FilesOrFolders)
            && ui.button("Выбрать файлы…").clicked()
        {
            action = Some(Action::Pick(task, false));
        }
        if matches!(task.input(), Input::Folder | Input::FilesOrFolders)
            && ui.button("Выбрать папку…").clicked()
        {
            action = Some(Action::Pick(task, true));
        }
    });
    action
}

fn show_error(ui: &mut egui::Ui, error: &str) {
    theme::status(ui, "Не удалось выполнить проверку", RED);
    if let Some(hint) = tasks::error_hint(error) {
        ui.label(hint);
        egui::CollapsingHeader::new("Сообщение модуля").show(ui, |ui| {
            ui.label(error);
        });
    } else {
        ui.label(error);
    }
}

fn newer_backup_result(candidate: &Value, current: &Value) -> bool {
    if candidate.get("job_id").is_none_or(Value::is_null)
        || candidate.get("job_id") != current.get("job_id")
        || (current["state"] != "running" && current["state"] != "canceling")
    {
        return false;
    }
    if candidate["state"] != "running" {
        return true;
    }
    if current["state"] == "canceling" {
        return false;
    }
    let restoring = candidate["phase"] == "restore";
    let was_restoring = current["phase"] == "restore";
    if restoring != was_restoring {
        return restoring;
    }
    let key = if restoring {
        "restored_bytes"
    } else {
        "checked"
    };
    candidate[key].as_u64().unwrap_or_default() > current[key].as_u64().unwrap_or_default()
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
        ScanState::Interrupted => ("Проверка прервана при закрытии AVScan", AMBER),
        ScanState::Finished if scan.scanned == 0 && scan.errors > 0 => {
            ("Не удалось полностью проверить ни одного файла", RED)
        }
        ScanState::Finished if scan.partial => ("Проверка завершена частично", AMBER),
        ScanState::Finished if scan.scanned == 0 => ("Нет файлов для проверки", AMBER),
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
    if let Some(version) = &scan.signature_version {
        ui.small(format!("База сигнатур — {version}"));
    }
    for (reason, count) in &scan.coverage_reasons {
        let label = match reason.as_str() {
            "access_denied" => "Нет доступа",
            "not_found" => "Путь не найден или недоступен",
            "read_failed" => "Ошибка чтения",
            "short_read" => "Файл прочитан не до конца",
            "file_changed" => "Файл изменился во время проверки",
            "archive_limit" => "Достигнут лимит архива",
            "archive_encrypted" => "Архив зашифрован",
            "archive_incomplete" => "Архив прочитан частично",
            "file_size_limit" => "Превышен размер файла",
            "file_count_limit" => "Достигнут лимит файлов",
            "unsupported_object" => "Ссылка или специальный файл",
            "retry_path_unavailable" => "Прежний путь недоступен для повтора",
            other => other,
        };
        ui.colored_label(AMBER, format!("{label} — {count}"));
    }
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
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        #[cfg(not(windows))]
        let _ = frame;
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
            #[cfg(windows)]
            Some(Action::Pick(task, folder)) => self.pick_paths(task, folder, frame),
            #[cfg(windows)]
            Some(Action::PickOsvDirectory) => self.pick_osv_directory(frame),
            #[cfg(windows)]
            Some(Action::PickCapture) => self.pick_capture(frame),
            Some(Action::RepeatCapture) => self.begin_capture(Command::RepeatCapture),
            Some(Action::AnalyzeRecoveredCapture(id)) => {
                self.begin_capture(Command::AnalyzeRecoveredCapture(id))
            }
            Some(Action::DeleteRecoveredCapture(id)) => {
                if let Some(worker) = &self.worker {
                    worker.send(Command::DeleteRecoveredCapture(id));
                }
            }
            Some(Action::CancelCapture) => {
                if let Some(worker) = &self.worker {
                    self.stage2.capture_canceling = true;
                    worker.send(Command::CancelCapture);
                }
            }
            #[cfg(windows)]
            Some(Action::ExportWindows) => self.export_windows(frame),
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
    fn an_empty_scan_reports_that_there_were_no_files() {
        let scan = ScanSnapshot::from_data(&serde_json::json!({
            "state": "finished", "scanned": 0, "flagged": 0, "skipped": 0,
            "errors": 0, "seconds": 0, "partial": false
        }))
        .unwrap();
        assert_eq!(scan_status(&scan), ("Нет файлов для проверки", AMBER));
    }

    #[test]
    fn backup_restore_progress_supersedes_verification_but_not_its_terminal_result() {
        let verify = json!({"job_id": "job1", "state":"running", "phase":"verify", "checked": 90});
        let restore =
            json!({"job_id":"job1", "state":"running","phase":"restore","restored_bytes": 2048});
        let done = json!({"job_id":"job1", "state":"restored"});
        assert!(newer_backup_result(&restore, &verify));
        assert!(!newer_backup_result(&verify, &restore));
        assert!(newer_backup_result(&done, &restore));
        assert!(!newer_backup_result(&restore, &done));
    }

    #[test]
    fn guided_layout_draws_tasks_and_plain_language_results_at_both_widths() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut app = App::initial(ctx.clone(), Vec::new());
        app.task = Task::Configuration;
        app.phase = Phase::Running;
        app.modules.push(ModuleRow {
            id: "vuln_scanner".into(),
            state: "running".into(),
            error: None,
            commands: vec!["vuln.scan_files".into()],
            scan_roots: None,
        });
        app.module_results.insert(
            "vuln_scanner".into(),
            Ok(Some(
                json!({"scanned_files": 1, "summary": {"high": 1}, "findings": [
                    {"message": "Устаревший образ", "file": "Dockerfile", "line": 1}
                ]}),
            )),
        );
        for width in [560.0, 1040.0] {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 720.0),
                )),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    app.draw(ui);
                });
            });
            output.textures_delta.clear();
            let labels: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|item| match &item.shape {
                    egui::Shape::Text(text) => Some(text.galley.text()),
                    _ => None,
                })
                .collect();
            for label in [
                "Антивирус",
                "Проверить файлы проекта",
                "Проверено файлов — 1",
                "Устаревший образ",
            ] {
                assert!(
                    labels.contains(&label),
                    "missing {label} at {width}: {labels:?}"
                );
            }
        }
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
