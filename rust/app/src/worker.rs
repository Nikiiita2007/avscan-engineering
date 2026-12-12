//! The background thread of the window: starts the orchestrator, polls the API, stops everything.

use crate::api::{Api, ModuleRow};
use crate::capture::{self, Capture, RecoveredCapture};
use crate::events::{self, BusEvent};
use crate::history::{self, HistoryPage};
use crate::settings::Settings;
use crate::text;

use avscan_launcher as launcher;
use eframe::egui;
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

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
    SettingsLoaded(Result<Settings, String>),
    OsvPreparation(Value),
    SettingsSaved(Result<(), String>),
    Lagged(u64),
    Stream(String),
    CommandDone(Done),
    CaptureProgress(Value),
    CaptureDone(Result<Value, String>, bool),
    CaptureRecovery(Result<Vec<RecoveredCapture>, String>),
    WindowsFindings(Vec<Value>),
    BackupStatus(Value),
    ProcessVersions(Value),
    IntegrityProfiles(Value),
    WindowsExport(Result<PathBuf, String>),
}

pub enum Command {
    Module {
        id: String,
        action: &'static str,
    },
    Run(Request),
    ScanHistory,
    ExportHistory,
    SaveSettings(Settings),
    ImportCapture(PathBuf),
    RepeatCapture,
    AnalyzeRecoveredCapture(String),
    DeleteRecoveredCapture(String),
    CancelCapture,
    ExportWindows {
        report: PathBuf,
        key: PathBuf,
        findings: Vec<Value>,
    },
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
    let result = api
        .command(&request.module_id, &request.command, &request.args)
        .and_then(|mut data| {
            if request.command != "proc.compare" {
                return Ok(data);
            }
            while data
                .as_ref()
                .is_some_and(|value| value["state"] == "running")
            {
                thread::sleep(Duration::from_millis(300));
                data = api.command(&request.module_id, "proc.compare_status", &json!({}))?;
            }
            let report = data.ok_or("Модуль процессов не вернул результат.")?;
            if report["state"] == "failed" {
                return Err(report["error"]
                    .as_str()
                    .unwrap_or("Сравнение не завершено.")
                    .into());
            }
            Ok(report.get("report").cloned())
        });
    let done = Done {
        module_id: request.module_id,
        command: request.command,
        result,
    };
    emit(tx, ctx, Event::CommandDone(done));
}

fn osv_archives(directory: &Path) -> Vec<(PathBuf, u64, SystemTime)> {
    ["crates.io", "npm"]
        .into_iter()
        .filter_map(|ecosystem| {
            [
                directory
                    .join("osv-scalibr")
                    .join(ecosystem)
                    .join("all.zip"),
                directory.join(ecosystem).join("all.zip"),
            ]
            .into_iter()
            .find_map(|path| {
                let meta = fs::symlink_metadata(&path).ok()?;
                if !meta.file_type().is_file() {
                    return None;
                }
                Some((path, meta.len(), meta.modified().ok()?))
            })
        })
        .collect()
}

fn watch_osv(
    api: Api,
    settings: Receiver<Option<PathBuf>>,
    events_tx: Sender<Event>,
    ctx: egui::Context,
    stop: Arc<AtomicBool>,
) {
    let mut directory = None;
    let mut observed = Vec::new();
    let mut submitted = None;
    let mut last_change = Instant::now();
    let mut active = false;
    while !stop.load(Ordering::Relaxed) {
        match settings.recv_timeout(POLL) {
            Ok(next) if next != directory => {
                directory = next;
                observed.clear();
                submitted = None;
                last_change = Instant::now();
            }
            Ok(_) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        let Some(path) = directory.as_deref() else {
            continue;
        };
        let current = osv_archives(path);
        if current != observed {
            observed = current;
            last_change = Instant::now();
        }
        if active {
            if let Ok(Some(report)) = api.command("vuln_scanner", "vuln.osv_status", &json!({})) {
                if report["state"] == "running" {
                    continue;
                }
                active = false;
                emit(&events_tx, &ctx, Event::OsvPreparation(report));
            } else {
                active = false;
                submitted = None;
            }
        }
        if submitted.as_ref() == Some(&observed) || last_change.elapsed() < Duration::from_secs(2) {
            continue;
        }
        if observed.is_empty() {
            emit(
                &events_tx,
                &ctx,
                Event::OsvPreparation(json!({
                    "directory": path, "state": "error", "message": "no OSV archives for Cargo or npm"
                })),
            );
            submitted = Some(observed.clone());
            continue;
        }
        let available = api.modules().is_ok_and(|rows| {
            rows.iter().any(|row| {
                row.id == "vuln_scanner"
                    && row.state == "running"
                    && row.commands.iter().any(|cmd| cmd == "vuln.prepare_osv")
            })
        });
        if !available {
            continue;
        }
        match api.command(
            "vuln_scanner",
            "vuln.prepare_osv",
            &json!({"osv_directory":path}),
        ) {
            Ok(Some(report)) => {
                active = true;
                submitted = Some(observed.clone());
                emit(&events_tx, &ctx, Event::OsvPreparation(report));
            }
            Err(error) if error.contains("already in progress") => active = true,
            result => {
                let message = result
                    .err()
                    .unwrap_or_else(|| "Нет ответа о подготовке базы".to_string());
                emit(
                    &events_tx,
                    &ctx,
                    Event::OsvPreparation(
                        json!({"directory":path,"state":"error","message":message}),
                    ),
                );
                submitted = Some(observed.clone());
            }
        }
    }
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
    let settings_dir = link.log_path.parent();
    let stop = Arc::new(AtomicBool::new(false));
    let (osv_tx, osv_rx) = mpsc::channel();
    let (osv_api, osv_events, osv_ctx, osv_stop) =
        (api.clone(), tx.clone(), ctx.clone(), stop.clone());
    thread::spawn(move || watch_osv(osv_api, osv_rx, osv_events, osv_ctx, osv_stop));
    if let Some(directory) = settings_dir {
        let settings = Settings::load(directory).map_err(|e| e.to_string());
        if let Ok(settings) = &settings {
            let _ = osv_tx.send(settings.osv_directory.clone());
        }
        emit(tx, ctx, Event::SettingsLoaded(settings));
    }
    events::spawn(&api, tx.clone(), ctx.clone(), stop.clone());
    if let Ok(list) = api.recent(HISTORY) {
        emit(tx, ctx, Event::History(list));
    }
    let mut rows: Vec<ModuleRow> = Vec::new();
    let mut last_log = String::new();
    let mut windows_loaded = false;
    let mut process_loaded = false;
    let mut backup_loaded = false;
    let mut profiles_loaded = false;
    let mut capture = None;
    let recovered = settings_dir
        .map(capture::recoverable)
        .transpose()
        .map(Option::unwrap_or_default);
    emit(tx, ctx, Event::CaptureRecovery(recovered.clone()));
    let mut recovered = recovered.unwrap_or_default();
    let mut import: Option<CaptureImport> = None;
    loop {
        if import.as_ref().is_some_and(|job| job.thread.is_finished()) {
            let job = import.take().expect("finished import");
            let (staged, result) = job
                .thread
                .join()
                .unwrap_or_else(|_| (None, Err("Ошибка сетевого анализа.".into())));
            capture = staged;
            emit(tx, ctx, Event::CaptureDone(result, capture.is_some()));
        }
        match rx.recv_timeout(POLL) {
            Ok(Command::Stop) | Err(RecvTimeoutError::Disconnected) => break,
            Ok(Command::Module { id, action }) => {
                if let Err(text) = api.module_action(&id, action) {
                    emit(tx, ctx, Event::ApiError(text));
                }
            }
            Ok(Command::SaveSettings(settings)) => {
                let result = settings_dir
                    .ok_or_else(|| "Папка профиля недоступна".to_string())
                    .and_then(|directory| settings.save(directory).map_err(|e| e.to_string()));
                if result.is_ok() {
                    let _ = osv_tx.send(settings.osv_directory);
                }
                emit(tx, ctx, Event::SettingsSaved(result));
            }
            Ok(Command::Run(request)) => {
                let api = api.clone();
                let tx = tx.clone();
                let ctx = ctx.clone();
                thread::spawn(move || run_command(&api, &tx, &ctx, request));
            }
            Ok(action @ (Command::ImportCapture(_) | Command::RepeatCapture)) => {
                if import.is_none() {
                    if let Some(directory) = settings_dir {
                        let source = match action {
                            Command::ImportCapture(path) => Some(path),
                            _ => None,
                        };
                        import = Some(start_capture(
                            source,
                            directory.into(),
                            capture.take(),
                            api.clone(),
                            tx.clone(),
                            ctx.clone(),
                        ));
                    } else {
                        emit(
                            tx,
                            ctx,
                            Event::CaptureDone(
                                Err("Папка профиля недоступна.".into()),
                                capture.is_some(),
                            ),
                        );
                    }
                }
            }
            Ok(Command::CancelCapture) => {
                if let Some(job) = &import {
                    job.cancel.store(true, Ordering::Relaxed);
                }
            }
            Ok(Command::AnalyzeRecoveredCapture(id)) if import.is_none() => {
                let result = if recovered.iter().any(|entry| entry.id == id) {
                    settings_dir
                        .ok_or_else(|| "Папка профиля недоступна.".to_string())
                        .and_then(|directory| capture::adopt(directory, &id))
                } else {
                    Err("Временная копия не найдена.".into())
                };
                match result {
                    Ok(staged) => {
                        recovered.retain(|entry| entry.id != id);
                        emit(tx, ctx, Event::CaptureRecovery(Ok(recovered.clone())));
                        let directory = settings_dir.expect("verified profile directory");
                        import = Some(start_capture(
                            None,
                            directory.into(),
                            Some(staged),
                            api.clone(),
                            tx.clone(),
                            ctx.clone(),
                        ));
                    }
                    Err(error) => emit(tx, ctx, Event::CaptureDone(Err(error), capture.is_some())),
                }
            }
            Ok(Command::DeleteRecoveredCapture(id)) if import.is_none() => {
                let result = if recovered.iter().any(|entry| entry.id == id) {
                    settings_dir
                        .ok_or_else(|| "Папка профиля недоступна.".to_string())
                        .and_then(|directory| capture::remove_recovered(directory, &id))
                } else {
                    Err("Временная копия не найдена.".into())
                };
                if result.is_ok() {
                    recovered.retain(|entry| entry.id != id);
                }
                emit(
                    tx,
                    ctx,
                    Event::CaptureRecovery(result.map(|()| recovered.clone())),
                );
            }
            Ok(Command::AnalyzeRecoveredCapture(_) | Command::DeleteRecoveredCapture(_)) => {}
            Ok(Command::ExportWindows {
                report,
                key,
                findings,
            }) => {
                let tx = tx.clone();
                let ctx = ctx.clone();
                thread::spawn(move || {
                    let result =
                        crate::journal_export::write(&report, &key, &findings).map(|()| report);
                    emit(&tx, &ctx, Event::WindowsExport(result));
                });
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
                if !list
                    .iter()
                    .any(|row| row.id == "backup_verifier" && row.state == "running")
                {
                    backup_loaded = false;
                }
                if !windows_loaded
                    && list
                        .iter()
                        .any(|row| row.id == "log_hunter" && row.state == "running")
                {
                    if let Ok(Some(report)) =
                        api.command("log_hunter", "log.windows_findings", &json!({}))
                    {
                        windows_loaded = true;
                        if let Some(items) = report["findings"].as_array() {
                            emit(tx, ctx, Event::WindowsFindings(items.clone()));
                        }
                    }
                }
                for (id, command, loaded, event) in [
                    (
                        "proc_scanner",
                        "proc.baseline_status",
                        &mut process_loaded,
                        Event::ProcessVersions as fn(Value) -> Event,
                    ),
                    (
                        "integrity_monitor",
                        "integrity.profiles",
                        &mut profiles_loaded,
                        Event::IntegrityProfiles,
                    ),
                    (
                        "backup_verifier",
                        "backup.status",
                        &mut backup_loaded,
                        Event::BackupStatus,
                    ),
                ] {
                    if !*loaded
                        && list.iter().any(|row| {
                            row.id == id
                                && row.state == "running"
                                && row.commands.iter().any(|name| name == command)
                        })
                    {
                        if let Ok(Some(report)) = api.command(id, command, &json!({})) {
                            *loaded = true;
                            emit(tx, ctx, event(report));
                        }
                    }
                }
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
    if let Some(job) = import.take() {
        job.cancel.store(true, Ordering::Relaxed);
        let _ = job.thread.join();
    }
    drop(capture);
    stop_modules(&api, &rows, link.session.as_mut());
    emit(tx, ctx, Event::Stopped);
}

struct CaptureImport {
    cancel: Arc<AtomicBool>,
    thread: thread::JoinHandle<(Option<Capture>, Result<Value, String>)>,
}

fn start_capture(
    source: Option<PathBuf>,
    profile: PathBuf,
    mut staged: Option<Capture>,
    api: Api,
    tx: Sender<Event>,
    ctx: egui::Context,
) -> CaptureImport {
    let cancel = Arc::new(AtomicBool::new(false));
    let stop = cancel.clone();
    let thread = thread::spawn(move || {
        let publish = |status| emit(&tx, &ctx, Event::CaptureProgress(status));
        let repeat = source.is_none();
        if let Some(source) = source {
            match capture::stage(&source, &profile, &stop, &publish) {
                Ok(capture) => staged = Some(capture),
                Err(error) => return (staged, Err(error)),
            }
        }
        let result = staged
            .as_ref()
            .ok_or_else(|| "Выберите локальный сетевой захват.".into())
            .and_then(|capture| capture.analyze(&api, repeat, &stop, &publish));
        (staged, result)
    });
    CaptureImport { cancel, thread }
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
