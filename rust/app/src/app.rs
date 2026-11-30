//! The window: state of the orchestrator, the table of modules, the command form, the findings
//! and the log.

use crate::api::ModuleRow;
use crate::events::BusEvent;
use crate::findings::{self, Filter, Finding, Progress, Severity};
use crate::form::{default_arg, Form};
use crate::text;
use crate::tray::{Tray, TrayAction};
use crate::worker::{Command, Done, Event, Request, Worker};

use avscan_launcher as launcher;
use eframe::egui;
use serde_json::{json, Value};
use std::time::Duration;

const GREEN: egui::Color32 = egui::Color32::from_rgb(80, 200, 120);
const YELLOW: egui::Color32 = egui::Color32::from_rgb(230, 190, 60);
const ORANGE: egui::Color32 = egui::Color32::from_rgb(235, 140, 60);
const BLUE: egui::Color32 = egui::Color32::from_rgb(110, 160, 230);
const RED: egui::Color32 = egui::Color32::from_rgb(230, 90, 90);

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
        _ => YELLOW,
    }
}

fn severity_color(severity: Severity) -> egui::Color32 {
    match severity {
        Severity::Critical => RED,
        Severity::High => ORANGE,
        Severity::Medium => YELLOW,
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
    running: u32,
    note: Option<(bool, String)>,
    findings: Vec<Finding>,
    next_seq: u64,
    filter: Filter,
    selected: Option<u64>,
    progress: Option<Progress>,
    scan_end: Option<String>,
    stream: String,
    tray: Option<Tray>,
    tooltip: String,
}

impl App {
    pub fn new(ctx: egui::Context, args: Vec<String>) -> Self {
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
            tab: Tab::Modules,
            form: Form::default(),
            running: 0,
            note: None,
            findings: Vec::new(),
            next_seq: 0,
            filter: Filter::default(),
            selected: None,
            progress: None,
            scan_end: None,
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
        self.progress = None;
        self.scan_end = None;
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

    fn take_event(&mut self, event: &BusEvent) {
        if let Some(progress) = findings::progress_from(event) {
            self.progress = Some(progress);
            self.scan_end = None;
        }
        if let Some(state) = findings::scan_done_state(event) {
            self.scan_end = Some(state);
        }
        self.next_seq += 1;
        if let Some(finding) = findings::finding_from(event, self.next_seq) {
            findings::push_finding(&mut self.findings, finding);
        }
    }

    fn finish_command(&mut self, done: Done) {
        self.running = self.running.saturating_sub(1);
        let ok = done.result.is_ok();
        let detail = match done.result {
            Ok(()) => text::DONE_OK.to_string(),
            Err(reason) => reason,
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
            }
            Event::Stopped => {
                self.phase = Phase::Stopped;
                self.worker = None;
            }
            Event::Bus(event) => self.take_event(&event),
            Event::History(list) => {
                for event in &list {
                    self.take_event(event);
                }
            }
            Event::Lagged(count) => self.stream = format!("{}: {count}", text::LAGGED),
            Event::Stream(text) => self.stream = text,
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

    fn progress_text(&self) -> String {
        let Some(progress) = &self.progress else {
            return text::SCAN_NONE.to_string();
        };
        let parts = [
            format!("{}: {}", text::STATE, state_text(&progress.state)),
            format!("{}: {}", text::SCANNED, progress.scanned),
            format!("{}: {}", text::FLAGGED, progress.flagged),
            format!("{}: {}", text::ERRORS, progress.errors),
            format!("{}: {:.0}", text::SECONDS, progress.seconds),
        ];
        let line = parts.join(", ");
        match &self.scan_end {
            Some(state) => format!("{}: {}. {line}", text::SCAN_END, state_text(state)),
            None => line,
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

    fn draw_modules(&self, ui: &mut egui::Ui) -> Option<Action> {
        let mut action = None;
        if self.modules.is_empty() {
            ui.label(text::NO_MODULES);
            return action;
        }
        let grid = egui::Grid::new("modules").striped(true);
        grid.show(ui, |ui| {
            for label in ["Модуль", "Состояние", "Команды", "Ошибка", ""]
            {
                ui.strong(label);
            }
            ui.end_row();
            for row in &self.modules {
                ui.label(row.id.as_str());
                ui.colored_label(state_color(&row.state), state_text(&row.state));
                ui.label(row.commands.join(", "));
                ui.label(row.error.as_deref().unwrap_or(""));
                ui.horizontal(|ui| {
                    if ui.button("Старт").clicked() {
                        action = Some(Action::Module(row.id.clone(), "start"));
                    }
                    if ui.button("Стоп").clicked() {
                        action = Some(Action::Module(row.id.clone(), "stop"));
                    }
                });
                ui.end_row();
            }
        });
        action
    }

    fn draw_log(&self, ui: &mut egui::Ui) {
        ui.label("Журнал оркестратора");
        let area = egui::ScrollArea::vertical()
            .stick_to_bottom(true)
            .auto_shrink([false, false]);
        area.show(ui, |ui| {
            ui.monospace(self.log.as_str());
        });
    }

    fn draw_modules_tab(&self, ui: &mut egui::Ui) -> Option<Action> {
        let action = self.draw_modules(ui);
        ui.separator();
        self.draw_log(ui);
        action
    }

    fn draw_check(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        let mut action = None;
        if self.modules.is_empty() {
            ui.label(text::NO_MODULES);
            return action;
        }
        self.form.sync(&self.modules);
        let ids: Vec<String> = self.modules.iter().map(|row| row.id.clone()).collect();
        let commands = self.commands_of(&self.form.module);
        let combo = egui::ComboBox::from_label(text::MODULE);
        let combo = combo.selected_text(self.form.module.as_str());
        combo.show_ui(ui, |ui| {
            for id in &ids {
                ui.selectable_value(&mut self.form.module, id.clone(), id.as_str());
            }
        });
        let combo = egui::ComboBox::from_label(text::COMMAND);
        let combo = combo.selected_text(self.form.command.as_str());
        combo.show_ui(ui, |ui| {
            for name in &commands {
                let label = name.as_str();
                let pick = ui.selectable_value(&mut self.form.command, name.clone(), label);
                if pick.changed() {
                    self.form.arg_name = default_arg(name).to_string();
                }
            }
        });
        ui.label(text::ARG_NAME);
        ui.text_edit_singleline(&mut self.form.arg_name);
        ui.label(text::PATHS);
        ui.text_edit_multiline(&mut self.form.paths);
        let ready = self.running == 0 && !self.form.command.is_empty();
        ui.horizontal(|ui| {
            let button = egui::Button::new(text::SEND);
            if ui.add_enabled(ready, button).clicked() {
                let module = self.form.module.clone();
                let name = self.form.command.clone();
                action = Some(Action::Run(module, name, self.form.args()));
            }
            if self.running > 0 {
                ui.spinner();
                ui.label(text::WAITING);
            }
        });
        if let Some((ok, message)) = &self.note {
            let color = if *ok { GREEN } else { RED };
            ui.colored_label(color, message.as_str());
        }
        ui.separator();
        ui.label(text::SCAN_TITLE);
        ui.label(self.progress_text());
        let has_antivirus = self.modules.iter().any(|row| row.id == "antivirus");
        if has_antivirus && ui.button(text::SCAN_STOP).clicked() {
            let module = "antivirus".to_string();
            let name = "scan.stop".to_string();
            action = Some(Action::Run(module, name, json!({})));
        }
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

    fn draw_tabs(&mut self, ui: &mut egui::Ui) {
        let findings = format!("{} ({})", text::TAB_FINDINGS, self.findings.len());
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.tab, Tab::Modules, text::TAB_MODULES);
            ui.selectable_value(&mut self.tab, Tab::Check, text::TAB_CHECK);
            ui.selectable_value(&mut self.tab, Tab::Findings, findings);
        });
    }

    fn draw(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        let mut action = None;
        ui.heading("AVScan");
        ui.horizontal_wrapped(|ui| {
            action = self.draw_status(ui);
        });
        if let Some(text) = &self.message {
            ui.colored_label(RED, text.as_str());
        }
        if !self.stream.is_empty() {
            ui.small(self.stream.as_str());
        }
        self.draw_tabs(ui);
        ui.separator();
        let next = match self.tab {
            Tab::Modules => self.draw_modules_tab(ui),
            Tab::Check => self.draw_check(ui),
            Tab::Findings => {
                self.draw_findings(ui);
                None
            }
        };
        if next.is_some() {
            action = next;
        }
        action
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
        assert_eq!(state_color("starting"), YELLOW);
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
        };
        let list = [row("running"), row("failed"), row("running")];
        assert_eq!(running_count(&list), 2);
    }
}
