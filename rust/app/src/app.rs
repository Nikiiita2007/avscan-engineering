//! The window: state of the orchestrator, the table of modules and the log.

use crate::api::ModuleRow;
use crate::worker::{Command, Event, Worker};

use avscan_launcher as launcher;
use eframe::egui;
use std::time::Duration;

const GREEN: egui::Color32 = egui::Color32::from_rgb(80, 200, 120);
const YELLOW: egui::Color32 = egui::Color32::from_rgb(230, 190, 60);
const RED: egui::Color32 = egui::Color32::from_rgb(230, 90, 90);

fn state_text(state: &str) -> &str {
    match state {
        "running" => "работает",
        "starting" => "запускается",
        "restarting" => "перезапускается",
        "stopped" => "остановлен",
        "failed" => "ошибка",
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

enum Phase {
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed(String),
}

/// What the user asked for in the last frame.
enum Action {
    Start,
    Stop,
    Module(String, &'static str),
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
        };
        app.start();
        app
    }

    fn start(&mut self) {
        self.modules.clear();
        self.log.clear();
        self.message = None;
        self.summary = None;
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

    fn pump(&mut self) {
        let Some(worker) = &self.worker else {
            return;
        };
        let events: Vec<Event> = worker.events.try_iter().collect();
        for event in events {
            self.apply(event);
        }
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
            ui.label("Данные о модулях пока не получены.");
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

    fn draw(&self, ui: &mut egui::Ui) -> Option<Action> {
        let mut action = None;
        ui.heading("AVScan");
        ui.horizontal_wrapped(|ui| {
            action = self.draw_status(ui);
        });
        if let Some(text) = &self.message {
            ui.colored_label(RED, text.as_str());
        }
        ui.separator();
        if let Some(next) = self.draw_modules(ui) {
            action = Some(next);
        }
        ui.separator();
        self.draw_log(ui);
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
        self.handle_close(&ctx);
        let mut action = None;
        egui::CentralPanel::default().show(ui, |ui| {
            action = self.draw(ui);
        });
        match action {
            Some(Action::Start) => self.start(),
            Some(Action::Stop) => self.stop(false),
            Some(Action::Module(id, verb)) => self.module_action(id, verb),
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
}
