//! The background thread of the window: starts the orchestrator, polls the API, stops everything.

use crate::api::{Api, ModuleRow};
use crate::events::{self, BusEvent};
use crate::history::{self, HistoryPage};
use crate::text;

use avscan_launcher as launcher;
use eframe::egui;
use serde_json::Value;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_secs(1);
const STOP_WAIT: Duration = Duration::from_secs(8);
const TAIL_BYTES: u64 = 32 * 1024;
const HISTORY: u32 = 500;

/// What the window shows about the orchestrator it works with.
#[derive(Debug, Clone)]
pub struct Summary {
    pub port: u16,
    /// True if the orchestrator was already running and the window only attached to it.
    pub attached: bool,
    pub modules: Vec<&'static str>,
}

/// A command for a module, sent from the form.
pub struct Request {
    pub module_id: String,
    pub command: String,
    pub args: Value,
}

/// The answer to a [`Request`].
pub struct Done {
    pub module_id: String,
    pub command: String,
    pub result: Result<Option<Value>, String>,
}

pub enum Event {
    Starting,
    Started(Summary),
    Modules(Vec<ModuleRow>),
    ApiError(String),
    Log(String),
    Failed(String),
    Stopped,
    /// One live event of the bus.
    Bus(BusEvent),
    /// The events the orchestrator remembers, oldest first.
    History(Vec<BusEvent>),
    ScanHistory(Result<HistoryPage, String>),
    ExportedHistory(Result<PathBuf, String>),
    Lagged(u64),
    Stream(String),
    CommandDone(Done),
}

pub enum Command {
    Module { id: String, action: &'static str },
    Run(Request),
    ScanHistory,
    ExportHistory,
    Stop,
}

pub struct Worker {
    pub events: Receiver<Event>,
    commands: Sender<Command>,
}

impl Worker {
    pub fn spawn(options: launcher::Options, ctx: egui::Context) -> Self {
        let (event_tx, events) = mpsc::channel();
        let (commands, command_rx) = mpsc::channel();
        thread::spawn(move || run(options, &event_tx, &command_rx, &ctx));
        Self { events, commands }
    }

    pub fn send(&self, command: Command) {
        let _ = self.commands.send(command);
    }
}

struct Link {
    session: Option<launcher::Session>,
    port: u16,
    token: String,
    log_path: PathBuf,
    summary: Summary,
}

fn connect(options: &launcher::Options) -> Result<Link, String> {
    match launcher::prepare(options)? {
        launcher::Prepared::AlreadyRunning(running) => {
            let summary = Summary {
                port: running.port,
                attached: true,
                modules: Vec::new(),
            };
            Ok(Link {
                session: None,
                port: running.port,
                token: running.token,
                log_path: running.data_dir.join("orchestrator.log"),
                summary,
            })
        }
        launcher::Prepared::Ready(plan) => {
            let session = (*plan).start()?;
            let info = session.info().clone();
            let summary = Summary {
                port: info.port,
                attached: false,
                modules: info.modules,
            };
            Ok(Link {
                session: Some(session),
                port: info.port,
                token: info.token,
                log_path: info.log_path,
                summary,
            })
        }
    }
}

pub fn emit(tx: &Sender<Event>, ctx: &egui::Context, event: Event) {
    let _ = tx.send(event);
    ctx.request_repaint();
}

/// The last part of the orchestrator log; empty if the file cannot be read.
fn read_tail(path: &Path) -> String {
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = size.saturating_sub(TAIL_BYTES);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut bytes = Vec::new();
    let _ = file.read_to_end(&mut bytes);
    String::from_utf8_lossy(&bytes).into_owned()
}

fn is_idle(state: &str) -> bool {
    state == "stopped" || state == "failed"
}

/// Stops every module politely, waits a little and then ends the orchestrator that this window
/// started. An orchestrator the window only attached to is left running.
fn stop_modules(api: &Api, rows: &[ModuleRow], session: Option<&mut launcher::Session>) {
    let Some(session) = session else {
        return;
    };
    for row in rows {
        let _ = api.module_action(&row.id, "stop");
    }
    let deadline = Instant::now() + STOP_WAIT;
    while Instant::now() < deadline {
        let idle = match api.modules() {
            Ok(list) => list.iter().all(|row| is_idle(&row.state)),
            Err(_) => true,
        };
        if idle {
            break;
        }
        thread::sleep(Duration::from_millis(300));
    }
    session.stop();
}

/// Runs in its own thread: a command can take up to 30 s and must not stop the polling.
fn run_command(api: &Api, tx: &Sender<Event>, ctx: &egui::Context, request: Request) {
    let result = api.command(&request.module_id, &request.command, &request.args);
    let done = Done {
        module_id: request.module_id,
        command: request.command,
        result,
    };
    emit(tx, ctx, Event::CommandDone(done));
}

fn run(
    options: launcher::Options,
    tx: &Sender<Event>,
    rx: &Receiver<Command>,
    ctx: &egui::Context,
) {
    emit(tx, ctx, Event::Starting);
    let mut link = match connect(&options) {
        Ok(link) => link,
        Err(text) => {
            emit(tx, ctx, Event::Failed(text));
            return;
        }
    };
    let api = Api::new(link.port, &link.token);
    emit(tx, ctx, Event::Started(link.summary.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    events::spawn(&api, tx.clone(), ctx.clone(), stop.clone());
    if let Ok(list) = api.recent(HISTORY) {
        emit(tx, ctx, Event::History(list));
    }
    let mut rows: Vec<ModuleRow> = Vec::new();
    let mut last_log = String::new();
    loop {
        match rx.recv_timeout(POLL) {
            Ok(Command::Stop) | Err(RecvTimeoutError::Disconnected) => break,
            Ok(Command::Module { id, action }) => {
                if let Err(text) = api.module_action(&id, action) {
                    emit(tx, ctx, Event::ApiError(text));
                }
            }
            Ok(Command::Run(request)) => {
                let api = api.clone();
                let tx = tx.clone();
                let ctx = ctx.clone();
                thread::spawn(move || run_command(&api, &tx, &ctx, request));
            }
            Ok(action @ (Command::ScanHistory | Command::ExportHistory)) => {
                let api = api.clone();
                let tx = tx.clone();
                let ctx = ctx.clone();
                let data_dir = link.log_path.parent().map(Path::to_path_buf);
                thread::spawn(move || {
                    let result = api.scan_history();
                    let event = if matches!(action, Command::ExportHistory) {
                        Event::ExportedHistory(result.and_then(|value| {
                            HistoryPage::from_value(&value)?;
                            let directory = data_dir
                                .as_deref()
                                .ok_or_else(|| "Папка профиля недоступна.".to_string())?;
                            history::export(directory, &value).map_err(|error| error.to_string())
                        }))
                    } else {
                        Event::ScanHistory(result.and_then(|value| HistoryPage::from_value(&value)))
                    };
                    emit(&tx, &ctx, event);
                });
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
        if let Some(session) = link.session.as_mut() {
            if !session.is_running() {
                stop.store(true, Ordering::Relaxed);
                let text = text::ORCH_STOPPED.to_string();
                emit(tx, ctx, Event::Failed(text));
                return;
            }
        }
        match api.modules() {
            Ok(list) => {
                rows.clone_from(&list);
                emit(tx, ctx, Event::Modules(list));
            }
            Err(text) => emit(tx, ctx, Event::ApiError(text)),
        }
        let log = read_tail(&link.log_path);
        if log != last_log {
            last_log.clone_from(&log);
            emit(tx, ctx, Event::Log(log));
        }
    }
    stop.store(true, Ordering::Relaxed);
    stop_modules(&api, &rows, link.session.as_mut());
    emit(tx, ctx, Event::Stopped);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("avscan-app-{name}-{}", std::process::id()))
    }

    #[test]
    fn the_log_is_read_and_a_missing_file_is_empty() {
        let path = temp_file("log");
        std::fs::write(&path, "first\nsecond\n").unwrap();
        assert_eq!(read_tail(&path), "first\nsecond\n");
        let _ = std::fs::remove_file(&path);
        assert_eq!(read_tail(&path), "");
    }

    #[test]
    fn only_the_end_of_a_big_log_is_kept() {
        let path = temp_file("big");
        std::fs::write(&path, "a".repeat(40_000)).unwrap();
        let text = read_tail(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(text.len() as u64, TAIL_BYTES);
    }

    #[test]
    fn only_stopped_and_failed_modules_are_idle() {
        assert!(is_idle("stopped"));
        assert!(is_idle("failed"));
        assert!(!is_idle("running"));
        assert!(!is_idle("starting"));
        assert!(!is_idle("restarting"));
    }
}
