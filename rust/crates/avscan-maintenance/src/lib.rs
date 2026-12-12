mod files;
mod profiles;
mod windows_log;

use avscan_module_kit::state;

use anyhow::{anyhow, ensure, Result};
use avscan_module_kit::{paths_from, recv, result_message, Out, Workers};
use avscan_protocol::{FrameReader, Message};
use serde_json::{json, Value};
use state::State;
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const WATCH: &str = "watch.json";
const BACKUP_STATUS: &str = "backup-status.json";
const RECONCILE: &str = "host.integrity.reconcile";
const PROTOCOL_QUEUE: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Module {
    Integrity,
    WindowsEvents,
    Backup,
}

impl Module {
    fn id(self) -> &'static str {
        match self {
            Self::Integrity => "integrity_monitor",
            Self::WindowsEvents => "windows_event_adapter",
            Self::Backup => "backup_verifier",
        }
    }

    fn capabilities(self) -> &'static [&'static str] {
        match self {
            Self::Integrity => &[
                "integrity.baseline",
                "integrity.check",
                "integrity.watch",
                "integrity.unwatch",
                "integrity.cancel",
                "integrity.profiles",
                "integrity.profile_prepare",
                "integrity.profile_commit",
                "integrity.profile_check",
                "integrity.profile_rollback",
                "integrity.profile_watch",
                "integrity.profile_unwatch",
            ],
            Self::WindowsEvents => &["winlog.collect", "winlog.cancel"],
            Self::Backup => &[
                "backup.catalog",
                "backup.verify",
                "backup.restore_sample",
                "backup.test_background",
                "backup.catalog_background",
                "backup.verify_background",
                "backup.status",
                "backup.resume",
                "backup.cancel",
            ],
        }
    }

    fn period(self, config: &Value) -> Result<Option<Duration>> {
        let limits = match self {
            Self::Integrity => Some((60, 30, 3600)),
            Self::WindowsEvents if cfg!(windows) => Some((15, 5, 3600)),
            _ => None,
        };
        let Some((default, min, max)) = limits else {
            return Ok(None);
        };
        let Some(value) = config.get("poll_seconds") else {
            return Ok(Some(Duration::from_secs(default)));
        };
        let seconds = value
            .as_u64()
            .ok_or_else(|| anyhow!("poll_seconds must be an integer"))?;
        if seconds == 0 {
            return Ok(None);
        }
        ensure!(
            (min..=max).contains(&seconds),
            "poll_seconds must be 0 or between {min} and {max}"
        );
        Ok(Some(Duration::from_secs(seconds)))
    }
}

struct Context {
    module: Module,
    state: State,
    roots: Vec<PathBuf>,
    channels: Vec<String>,
    windows_acks: Mutex<BTreeSet<String>>,
    windows_backlog: AtomicBool,
    last_integrity: Mutex<Option<String>>,
    integrity_index: Mutex<files::IntegrityWatch>,
    integrity_full: AtomicBool,
    profiles: Mutex<profiles::Profiles>,
    profiles_reconcile: AtomicBool,
    legacy_watch: AtomicBool,
    backup_status: Mutex<Value>,
    out: Out,
}

impl Context {
    fn new(module: Module, config: &Value, out: Out) -> Result<Self> {
        let state_path = config
            .get("state_dir")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("configure an absolute state_dir"))?;
        let state = State::open(Path::new(state_path))?;
        let profiles = if module == Module::Integrity {
            profiles::Profiles::load(&state)?
        } else {
            profiles::Profiles::default()
        };
        let backup_status = if module == Module::Backup {
            match state.read::<Value>(BACKUP_STATUS) {
                Ok(Some(mut status)) if status["state"] == "running" => {
                    status["state"] = json!("interrupted");
                    status["resumable"] = json!(Self::resumable_backup(&status));
                    status
                }
                Ok(Some(status)) => status,
                Ok(None) => json!({"state": "idle"}),
                Err(error) => json!({"state": "incomplete", "message": format!("{error:#}")}),
            }
        } else {
            json!({"state": "idle"})
        };
        Ok(Self {
            module,
            state,
            roots: paths_from(config.get("command_roots")),
            channels: if module == Module::WindowsEvents {
                windows_log::channels(config)?
            } else {
                Vec::new()
            },
            windows_acks: Mutex::new(BTreeSet::new()),
            windows_backlog: AtomicBool::new(false),
            last_integrity: Mutex::new(None),
            integrity_index: Mutex::default(),
            integrity_full: AtomicBool::new(false),
            profiles: Mutex::new(profiles),
            profiles_reconcile: AtomicBool::new(false),
            legacy_watch: AtomicBool::new(false),
            backup_status: Mutex::new(backup_status),
            out,
        })
    }

    fn run(&self, name: &str, args: &Value, stop: &AtomicBool) -> Result<Value> {
        if name.starts_with("integrity.profile") {
            return self
                .profiles
                .lock()
                .map_err(|_| anyhow!("profile state unavailable"))?
                .command(name, args, &self.state, &self.roots, stop);
        }
        if matches!(name, "integrity.unwatch" | "winlog.collect") {
            ensure!(
                args.as_object().is_some_and(|fields| fields.is_empty()),
                "this command takes no arguments"
            );
            if name == "winlog.collect" {
                ensure!(cfg!(windows), "Windows Event Log is available on Windows");
                return self.collect_windows(stop);
            }
            self.state.write(WATCH, &Option::<PathBuf>::None, true)?;
            self.legacy_watch.store(false, Ordering::Relaxed);
            self.reset_integrity()?;
            return Ok(json!({"state": "unwatched"}));
        }
        ensure!(
            args.as_object().is_some_and(|fields| fields.len() == 1),
            "this command takes one paths argument"
        );
        let root = files::requested_root(args, &self.roots, &self.state)?;
        match name {
            "integrity.baseline" | "backup.catalog" => files::capture(&self.state, &root, stop),
            "integrity.check" => files::compare(&self.state, &root, stop),
            "backup.verify" => {
                files::compare(&self.state, &root, stop).map(files::backup_verification)
            }
            "backup.restore_sample" => files::restore_sample(&self.state, &root, stop),
            "integrity.watch" => {
                files::load(&self.state, &root)?;
                self.state.write(WATCH, &Some(&root), true)?;
                self.reset_integrity()?;
                self.legacy_watch.store(true, Ordering::Relaxed);
                Ok(json!({"state": "watching", "root": root}))
            }
            _ => Err(anyhow!("unsupported command")),
        }
    }

    fn reset_integrity(&self) -> Result<()> {
        *self
            .integrity_index
            .lock()
            .map_err(|_| anyhow!("watch state poisoned"))? = files::IntegrityWatch::default();
        *self
            .last_integrity
            .lock()
            .map_err(|_| anyhow!("watch state poisoned"))? = None;
        Ok(())
    }

    fn set_backup_status(&self, status: &Value) -> Result<()> {
        self.state.write(BACKUP_STATUS, status, true)?;
        *self
            .backup_status
            .lock()
            .map_err(|_| anyhow!("backup status unavailable"))? = status.clone();
        Ok(())
    }

    fn resumable_backup(status: &Value) -> bool {
        status["job_id"].is_string()
            && matches!(
                status["operation"]["command"].as_str(),
                Some("backup.verify_background" | "backup.test_background")
            )
            && status["operation"]["args"].is_object()
    }

    fn backup_request(
        &self,
        name: String,
        args: Value,
        id: &str,
    ) -> Result<(String, Value, Value)> {
        let (name, args) = if name == "backup.resume" {
            let latest = self
                .backup_status
                .lock()
                .map_err(|_| anyhow!("backup status unavailable"))?;
            ensure!(
                args.as_object().is_some_and(|fields| fields.len() == 1)
                    && args["job_id"].is_string()
                    && latest["job_id"] == args["job_id"]
                    && matches!(latest["state"].as_str(), Some("interrupted" | "stopped"))
                    && Self::resumable_backup(&latest),
                "no matching interrupted backup check can be resumed"
            );
            (
                latest["operation"]["command"]
                    .as_str()
                    .expect("checked operation")
                    .to_owned(),
                latest["operation"]["args"].clone(),
            )
        } else {
            (name, args)
        };
        let root = files::requested_root(&args, &self.roots, &self.state)?;
        let fields = args
            .as_object()
            .ok_or_else(|| anyhow!("backup arguments must be an object"))?;
        let test = name == "backup.test_background";
        ensure!(
            fields
                .keys()
                .all(|key| key == "paths" || test && key == "large_mib"),
            "unknown backup argument"
        );
        let mut arguments = json!({"paths": [root]});
        if let Some(limit) = fields.get("large_mib") {
            ensure!(
                limit
                    .as_u64()
                    .is_some_and(|v| (8..=files::MAX_LARGE_MIB).contains(&v)),
                "invalid large_mib"
            );
            arguments["large_mib"] = limit.clone();
        }
        let accepted = json!({"state": "running", "job_id": id, "checked": 0, "root": root,
            "operation": {"command": name, "args": arguments}});
        self.set_backup_status(&accepted)?;
        Ok((name, arguments, accepted))
    }

    fn update_backup(&self, mut report: Value, operation: &Value) -> bool {
        report["operation"] = operation.clone();
        report["resumable"] =
            json!(report["state"] == "stopped" && Self::resumable_backup(&report));
        let mut persisted = true;
        if let Err(error) = self.set_backup_status(&report) {
            persisted = false;
            report["warning"] = json!(format!("saving backup status: {error:#}"));
            if let Ok(mut latest) = self.backup_status.lock() {
                *latest = report.clone();
            }
        }
        let _ = self.report(&report);
        persisted
    }

    fn backup_job(&self, name: &str, args: &Value, id: &str, stop: &AtomicBool) {
        let capture = name == "backup.catalog_background";
        let test = name == "backup.test_background";
        let operation = json!({"command": name, "args": args});
        let run = || {
            let fields = args
                .as_object()
                .ok_or_else(|| anyhow!("backup arguments must be an object"))?;
            ensure!(
                fields
                    .keys()
                    .all(|key| key == "paths" || test && key == "large_mib"),
                "unknown backup argument"
            );
            let large_mib = match fields.get("large_mib") {
                Some(limit) => limit
                    .as_u64()
                    .filter(|v| (8..=files::MAX_LARGE_MIB).contains(v))
                    .ok_or_else(|| {
                        anyhow!("large_mib must be between 8 and {}", files::MAX_LARGE_MIB)
                    })?,
                None => files::DEFAULT_LARGE_MIB,
            };
            let root = files::requested_root(args, &self.roots, &self.state)?;
            let verify = files::backup_background(
                &self.state,
                &root,
                capture,
                stop,
                |checked, reused| {
                    let progress = json!({"state": "running", "phase": if capture {"catalogue"} else {"verify"},
                    "job_id": id, "checked": checked, "reused_files": reused});
                    self.update_backup(progress, &operation);
                },
            )?;
            if capture {
                return Ok(verify);
            }
            let mut verify = files::backup_verification(verify);
            if !test {
                return Ok(verify);
            }
            if verify["state"] != "verified" {
                verify["verification"]["sample_restore"] = json!("skipped");
                return Ok(verify);
            }
            let restore =
                files::restore_with_options(&self.state, &root, stop, large_mib, |done, total| {
                    let progress = json!({"state": "running", "phase": "restore", "job_id": id,
                    "restored_bytes": done, "restore_total_bytes": total,
                    "verification": verify["verification"]});
                    self.update_backup(progress, &operation);
                });
            match restore {
                Ok(mut restored) => {
                    restored["verification"]["integrity"] = json!("confirmed");
                    Ok(restored)
                }
                Err(error) => {
                    verify["state"] = json!(if stop.load(Ordering::Relaxed) {
                        "stopped"
                    } else {
                        "incomplete"
                    });
                    verify["verification"]["sample_restore"] = json!("incomplete");
                    verify["message"] = json!(format!("{error:#}"));
                    Ok(verify)
                }
            }
        };
        let mut report = match run() {
            Ok(report) => report,
            Err(error) => json!({
                "state": if stop.load(Ordering::Relaxed) { "stopped" } else { "incomplete" },
                "message": format!("{error:#}"),
            }),
        };
        report["job_id"] = json!(id);
        report["root"] = args["paths"][0].clone();
        if matches!(report["state"].as_str(), Some("stopped" | "incomplete")) {
            if let Ok(previous) = self.backup_status.lock() {
                if previous["job_id"] == id {
                    for field in [
                        "phase",
                        "checked",
                        "reused_files",
                        "restored_bytes",
                        "restore_total_bytes",
                    ] {
                        if let Some(value) =
                            previous.get(field).filter(|_| report.get(field).is_none())
                        {
                            report[field] = value.clone();
                        }
                    }
                }
            }
        }
        let complete = matches!(
            report["state"].as_str(),
            Some("verified" | "differences" | "restored")
        );
        if self.update_backup(report, &operation) && complete {
            let _ = files::discard_backup_checkpoint(&self.state, files::VERIFY_CHECKPOINT);
        }
    }

    fn collect_windows(&self, stop: &AtomicBool) -> Result<Value> {
        let report = windows_log::collect(
            self.module.id(),
            &self.state,
            &self.channels,
            &self.out,
            stop,
            &self.windows_acks,
        )?;
        let catch_up = report["backlog"] == true && report["records"].as_u64().unwrap_or(0) > 0;
        self.windows_backlog.store(catch_up, Ordering::Relaxed);
        Ok(report)
    }

    fn tick(&self, stop: &AtomicBool) -> Result<()> {
        let report = match self.module {
            Module::Integrity => {
                if !self.legacy_watch.load(Ordering::Relaxed) {
                    return Ok(());
                }
                let Some(root) = self.state.read::<Option<PathBuf>>(WATCH)?.flatten() else {
                    return Ok(());
                };
                let root = files::root(&root, &self.roots, &self.state)?;
                let report = self
                    .integrity_index
                    .lock()
                    .map_err(|_| anyhow!("watch state poisoned"))?
                    .check(
                        &self.state,
                        &root,
                        stop,
                        self.integrity_full.swap(false, Ordering::Relaxed),
                    )?;
                let fingerprint = report["change_fingerprint"].as_str().map(str::to_string);
                let mut last = self
                    .last_integrity
                    .lock()
                    .map_err(|_| anyhow!("watch state poisoned"))?;
                if *last == fingerprint {
                    return Ok(());
                }
                self.report(&report)?;
                *last = fingerprint;
                return Ok(());
            }
            Module::WindowsEvents => self.collect_windows(stop)?,
            Module::Backup => return Ok(()),
        };
        if report["records"].as_u64().unwrap_or(0) > 0
            || report["state"] == "partial"
            || report["backlog"] == true
        {
            self.report(&report)?;
        }
        Ok(())
    }

    fn report(&self, report: &Value) -> Result<()> {
        let id = self.module.id();
        self.out
            .event(id, &format!("{id}.report"), report.clone())?;
        let differences = report["differences"].as_u64().unwrap_or(0);
        if differences != 0 {
            self.out.event(id, &format!("{id}.finding"), json!({
                "rule": if self.module == Module::Integrity { "file_integrity.changed" } else { "backup.differences" },
                "severity": if self.module == Module::Integrity { "medium" } else { "high" },
                "message": format!("{differences} file differences relative to the reference"),
                "root": report["root"], "profile": report["profile"], "added": report["added"], "changed": report["changed"],
                "missing": report["missing"], "changes": report["changes"], "folders": report["folders"],
            }))?;
        }
        Ok(())
    }

    fn respond(&self, id: Option<&str>, result: Result<Value>) -> Result<()> {
        let message = match result {
            Ok(data) => {
                let mut message = result_message(self.module.id(), id, true, None);
                message.payload.insert("data".to_string(), data);
                message
            }
            Err(error) => result_message(self.module.id(), id, false, Some(&format!("{error:#}"))),
        };
        self.out.send(&message)?;
        Ok(())
    }
}

fn reply(module: Module, name: &str, payload: Value) -> Message {
    Message::new(name)
        .with_module(module.id())
        .with_payload(payload)
}

fn spawn_reader() -> mpsc::Receiver<Result<Message>> {
    let (sender, receiver) = mpsc::sync_channel(PROTOCOL_QUEUE);
    thread::spawn(move || {
        let stdin = io::stdin();
        let mut input = stdin.lock();
        let mut frames = FrameReader::new();
        loop {
            let item = match recv(&mut input, &mut frames) {
                Ok(Some(message)) => Ok(message),
                Ok(None) => break,
                Err(error) => {
                    let _ = sender.send(Err(error.into()));
                    break;
                }
            };
            if sender.send(item).is_err() {
                break;
            }
        }
    });
    receiver
}

/// Run one of the packaged binaries with the standard bounded AVScan protocol.
pub fn run(module: Module) -> Result<()> {
    let incoming = spawn_reader();
    let out = Out::new(Box::new(io::stdout()));
    let Ok(hello) = incoming.recv() else {
        return Ok(());
    };
    let hello = hello?;
    ensure!(
        hello.msg_type == "hello" && hello.payload["host_api"].as_u64() == Some(1),
        "expected hello with host_api 1"
    );
    out.send(&reply(module, "hello_ack", json!({
        "api_version": 1, "module_version": env!("CARGO_PKG_VERSION"), "capabilities": module.capabilities(),
    })))?;
    let Ok(start) = incoming.recv() else {
        return Ok(());
    };
    let start = start?;
    ensure!(start.msg_type == "start", "expected start");
    let config = &start.payload["config"];
    let configure = || {
        Ok::<_, anyhow::Error>((
            module.period(config)?,
            Arc::new(Context::new(module, config, out.clone())?),
        ))
    };
    let (period, context) = match configure() {
        Ok(configured) => configured,
        Err(error) => {
            out.send(&reply(
                module,
                "error",
                json!({"message": format!("{error:#}")}),
            ))?;
            return Err(error);
        }
    };
    out.send(&reply(module, "started", json!({})))?;

    let cancel = Arc::new(AtomicBool::new(false));
    let mut workers = Workers::new(1);
    let mut next = period.map(|period| Instant::now() + period);
    let mut earliest = Instant::now();
    let outcome = (|| -> Result<bool> {
        loop {
            match incoming.recv_timeout(Duration::from_millis(100)) {
                Ok(message) => {
                    let message = message?;
                    match message.msg_type.as_str() {
                        "stop" => return Ok(true),
                        "ping" => {
                            let mut pong = reply(module, "pong", json!({}));
                            pong.id = message.id;
                            out.send(&pong)?;
                        }
                        "event"
                            if module == Module::Integrity
                                && message.payload["topic"] == RECONCILE
                                && message.payload["source"] == "host" =>
                        {
                            context.integrity_full.store(true, Ordering::Relaxed);
                            context.profiles_reconcile.store(true, Ordering::Relaxed);
                            if let Some(due) = &mut next {
                                *due = (*due).min(earliest.max(Instant::now()));
                            }
                        }
                        "event"
                            if module == Module::WindowsEvents
                                && message.payload["topic"] == windows_log::ACK_TOPIC
                                && message.payload["source"] == "log_hunter" =>
                        {
                            if let Some(id) = message.payload["data"]["batch_id"]
                                .as_str()
                                .filter(|id| windows_log::valid_batch_id(id))
                            {
                                let mut acks = context
                                    .windows_acks
                                    .lock()
                                    .map_err(|_| anyhow!("event acknowledgements unavailable"))?;
                                if acks.len() < windows_log::OUTBOX_LIMIT * 2 {
                                    acks.insert(id.to_string());
                                }
                            }
                        }
                        "command" => {
                            let name = message.payload["name"].as_str().unwrap_or("").to_string();
                            let id = message.id;
                            let args = message
                                .payload
                                .get("args")
                                .cloned()
                                .unwrap_or_else(|| json!({}));
                            if !module.capabilities().contains(&name.as_str()) {
                                context
                                    .respond(id.as_deref(), Err(anyhow!("unsupported command")))?;
                            } else if name == "backup.status" {
                                let result =
                                    if args.as_object().is_some_and(|fields| fields.is_empty()) {
                                        context
                                            .backup_status
                                            .lock()
                                            .map(|status| status.clone())
                                            .map_err(|_| anyhow!("backup status unavailable"))
                                    } else {
                                        Err(anyhow!("this command takes no arguments"))
                                    };
                                context.respond(id.as_deref(), result)?;
                            } else if name.ends_with(".cancel") {
                                let active = workers.active() > 0;
                                if active {
                                    cancel.store(true, Ordering::Relaxed);
                                }
                                context.respond(
                                    id.as_deref(),
                                    Ok(json!({"state": if active { "canceling" } else { "idle" }})),
                                )?;
                            } else if workers.try_acquire() {
                                cancel.store(false, Ordering::Relaxed);
                                let cancel = cancel.clone();
                                let context = context.clone();
                                if matches!(
                                    name.as_str(),
                                    "backup.catalog_background"
                                        | "backup.verify_background"
                                        | "backup.test_background"
                                        | "backup.resume"
                                ) {
                                    let job_id = state::nonce();
                                    match context.backup_request(name, args, &job_id) {
                                        Ok((name, args, accepted)) => {
                                            context.respond(id.as_deref(), Ok(accepted))?;
                                            workers.spawn(move || {
                                                context.backup_job(&name, &args, &job_id, &cancel)
                                            });
                                        }
                                        Err(error) => {
                                            workers.release();
                                            context.respond(id.as_deref(), Err(error))?;
                                        }
                                    }
                                } else {
                                    workers.spawn(move || {
                                        let result =
                                            context.run(&name, &args, &cancel).and_then(|report| {
                                                context.report(&report)?;
                                                Ok(report)
                                            });
                                        let _ = context.respond(id.as_deref(), result);
                                    });
                                }
                            } else {
                                context.respond(
                                    id.as_deref(),
                                    Err(anyhow!("module already has an operation in progress")),
                                )?;
                            }
                        }
                        _ => {}
                    }
                }
                Err(RecvTimeoutError::Disconnected) => return Ok(false),
                Err(RecvTimeoutError::Timeout) => {}
            }
            let now = Instant::now();
            if module == Module::Integrity
                && context.profiles.try_lock().is_ok_and(|profiles| {
                    if context.profiles_reconcile.swap(false, Ordering::Relaxed) {
                        profiles.force_reconciliation();
                    }
                    profiles.has_due()
                })
                && workers.try_acquire()
            {
                cancel.store(false, Ordering::Relaxed);
                let context = context.clone();
                let cancel = cancel.clone();
                workers.spawn(move || {
                    if let Ok(mut profiles) = context.profiles.lock() {
                        if let Some(mut report) =
                            profiles.tick(&context.state, &context.roots, &cancel, |mut status| {
                                status["background"] = json!(true);
                                let _ = context.report(&status);
                            })
                        {
                            report["background"] = json!(true);
                            let _ = context.report(&report);
                        }
                    }
                });
            }
            if module == Module::WindowsEvents
                && context.windows_backlog.swap(false, Ordering::Relaxed)
            {
                if let Some(due) = &mut next {
                    *due = (*due).min(now + Duration::from_secs(1));
                }
            }
            if let Some(period) = period {
                if next.is_some_and(|due| now >= due) && workers.try_acquire() {
                    earliest = now + period;
                    next = Some(earliest);
                    cancel.store(false, Ordering::Relaxed);
                    let cancel = cancel.clone();
                    let context = context.clone();
                    workers.spawn(move || {
                        if let Err(error) = context.tick(&cancel) {
                            let id = context.module.id();
                            let _ = context.out.event(
                                id,
                                &format!("{id}.report"),
                                json!({
                                    "state": "incomplete", "message": format!("{error:#}"),
                                }),
                            );
                        }
                    });
                }
            }
        }
    })();
    cancel.store(true, Ordering::Relaxed);
    workers.join_all();
    if outcome? {
        out.send(&reply(module, "stopped", json!({})))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn interrupted_backup_revalidates_saved_files_only_after_explicit_resume() {
        let directory =
            std::env::temp_dir().join(format!("avscan-backup-recovery-{}", state::nonce()));
        let input = directory.join("input");
        let profile = directory.join("profile");
        fs::create_dir_all(&input).unwrap();
        fs::write(input.join("one.txt"), b"original one").unwrap();
        fs::write(input.join("two.txt"), b"original two").unwrap();
        let config = json!({"state_dir": profile, "command_roots": [input]});
        let args = json!({"paths": [input]});
        let stop = AtomicBool::new(false);
        {
            let context =
                Context::new(Module::Backup, &config, Out::new(Box::new(io::sink()))).unwrap();
            let root = files::requested_root(&args, &context.roots, &context.state).unwrap();
            files::capture(&context.state, &root, &stop).unwrap();
            context
                .backup_request("backup.test_background".into(), args.clone(), "old-job")
                .unwrap();
            files::backup_background(&context.state, &root, false, &stop, |_, _| {}).unwrap();
        }
        fs::write(input.join("one.txt"), b"updated after interruption").unwrap();
        {
            let context =
                Context::new(Module::Backup, &config, Out::new(Box::new(io::sink()))).unwrap();
            let interrupted = context.backup_status.lock().unwrap().clone();
            assert_eq!(interrupted["state"], "interrupted");
            assert_eq!(interrupted["resumable"], true);
            assert!(context
                .backup_request(
                    "backup.resume".into(),
                    json!({"job_id": "unrelated-job"}),
                    "wrong-job"
                )
                .is_err());
            let (command, args, _) = context
                .backup_request(
                    "backup.resume".into(),
                    json!({"job_id": "old-job"}),
                    "new-job",
                )
                .unwrap();
            context.backup_job(&command, &args, "new-job", &stop);
            let restored = context.backup_status.lock().unwrap().clone();
            assert_eq!(restored["job_id"], "new-job");
            assert_eq!(restored["state"], "differences");
            assert_eq!(restored["changed"], 1);
            assert_eq!(restored["reused_files"], 1);
            assert_eq!(restored["verification"]["sample_restore"], "skipped");
            assert!(!context
                .state
                .directory
                .join(files::VERIFY_CHECKPOINT)
                .exists());
        }
        fs::remove_dir_all(directory).unwrap();
    }
}
