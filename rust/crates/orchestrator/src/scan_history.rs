//! Bounded on-disk history of terminal antivirus reports.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tracing::warn;

const RETAINED_REPORTS: usize = 200;
const MAX_REPORT_BYTES: u64 = 32 * 1024;
const MAX_PATHS: usize = 12;
static NEXT_WRITE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
pub struct ScanHistory {
    directory: PathBuf,
    write_failed: Arc<AtomicBool>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Scope {
    All,
    Selected,
}

#[derive(Debug, Deserialize, Serialize)]
enum ScanCommand {
    #[serde(rename = "scan.file")]
    File,
    #[serde(rename = "scan.full")]
    Full,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum TerminalState {
    Finished,
    Stopped,
    Failed,
    Interrupted,
}

#[derive(Debug, Deserialize, Serialize)]
struct Report {
    id: String,
    started_at: String,
    command: ScanCommand,
    scope: Scope,
    path_count: usize,
    paths: Vec<String>,
    state: TerminalState,
    scanned: u64,
    flagged: u64,
    skipped: u64,
    errors: u64,
    seconds: u64,
    partial: bool,
    truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature_version: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    coverage_reasons: BTreeMap<String, u64>,
    #[serde(default)]
    retry_count: u64,
    #[serde(default)]
    retry_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retry_of: Option<String>,
    #[serde(default)]
    retry_paths_incomplete: bool,
}

impl Report {
    fn normalize_coverage(&mut self) {
        self.partial |= matches!(
            self.state,
            TerminalState::Stopped | TerminalState::Interrupted
        );
    }

    fn valid(&self) -> bool {
        let timestamp = self.started_at.as_bytes();
        valid_id(&self.id)
            && timestamp.len() == 20
            && timestamp[4] == b'-'
            && timestamp[7] == b'-'
            && timestamp[10] == b'T'
            && timestamp[13] == b':'
            && timestamp[16] == b':'
            && timestamp[19] == b'Z'
            && timestamp
                .iter()
                .enumerate()
                .all(|(i, b)| [4, 7, 10, 13, 16, 19].contains(&i) || b.is_ascii_digit())
            && self
                .signature_version
                .as_ref()
                .is_none_or(|version| version.len() <= 128)
            && self.coverage_reasons.len() <= 16
            && self.coverage_reasons.keys().all(|key| key.len() <= 32)
            && self.retry_of.as_deref().is_none_or(valid_id)
            && self.paths.len() <= MAX_PATHS
            && self.paths.len() <= self.path_count
            && self
                .paths
                .iter()
                .all(|path| !path.is_empty() && path.len() <= 384)
            && !(matches!(self.command, ScanCommand::File) && matches!(self.scope, Scope::All))
    }
}

#[derive(Serialize)]
pub struct HistoryPage {
    version: u8,
    limit: usize,
    scans: Vec<Report>,
    warning: bool,
}

fn valid_id(id: &str) -> bool {
    id.len() <= 64
        && id.split('-').count() == 3
        && id
            .split('-')
            .all(|part| part.parse::<u64>().is_ok() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn id_from_path(path: &Path) -> Option<&str> {
    if path.extension()?.to_str()? != "json" {
        return None;
    }
    let id = path.file_stem()?.to_str()?;
    valid_id(id).then_some(id)
}

fn read_report(path: &Path, id: &str) -> io::Result<Report> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_REPORT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_REPORT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "scan report is too large",
        ));
    }
    let mut report: Report = serde_json::from_slice(&bytes)?;
    report.normalize_coverage();
    if !report.valid() || report.id != id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid scan report",
        ));
    }
    Ok(report)
}

impl ScanHistory {
    pub fn beside_config(config: &Path) -> Self {
        Self {
            directory: config.with_file_name("scan-history"),
            write_failed: Arc::new(AtomicBool::new(false)),
        }
    }

    fn report_files(&self) -> io::Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let path = entry.path();
            if id_from_path(&path).is_some() && entry.file_type()?.is_file() {
                files.push(path);
            }
        }
        files.sort_unstable_by(|a, b| {
            let key = |path: &Path| {
                id_from_path(path)
                    .and_then(|id| id.split('-').next()?.parse::<u64>().ok())
                    .unwrap_or(0)
            };
            key(b).cmp(&key(a)).then_with(|| b.cmp(a))
        });
        Ok(files)
    }

    fn write_atomic(&self, report: &Report, extension: &str) -> io::Result<()> {
        if !report.valid() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid scan report",
            ));
        }
        fs::create_dir_all(&self.directory)?;
        if !fs::symlink_metadata(&self.directory)?.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "history is not a directory",
            ));
        }
        let final_path = self.directory.join(format!("{}.{extension}", report.id));
        let sequence = NEXT_WRITE.fetch_add(1, Ordering::Relaxed);
        let staging = self.directory.join(format!(
            ".{}.{}.{}.pending",
            report.id,
            std::process::id(),
            sequence
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staging)?;
        let commit = (|| {
            serde_json::to_writer(&mut file, report)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            Ok::<_, io::Error>(())
        })();
        drop(file);
        if let Err(error) = commit.and_then(|()| fs::rename(&staging, &final_path)) {
            let _ = fs::remove_file(staging);
            return Err(error);
        }
        Ok(())
    }

    fn checkpoint(&self, mut value: Value) -> io::Result<()> {
        if value["state"] != "running" || value["command"] != "scan.full" {
            return Ok(());
        }
        value["state"] = Value::String("interrupted".into());
        let mut report: Report = serde_json::from_value(value)?;
        report.normalize_coverage();
        report.retry_available = false;
        report.retry_paths_incomplete = true;
        self.write_atomic(&report, "active")
    }

    fn finish(&self, report: &Report) -> io::Result<()> {
        if !report.valid() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid scan report",
            ));
        }
        let final_path = self.directory.join(format!("{}.json", report.id));
        if !final_path.is_file() {
            self.write_atomic(report, "json")?;
        }
        let active = self.directory.join(format!("{}.active", report.id));
        if let Err(error) = fs::remove_file(active) {
            if error.kind() != io::ErrorKind::NotFound {
                return Err(error);
            }
        }
        for path in self.report_files()?.into_iter().skip(RETAINED_REPORTS) {
            if let Err(error) = fs::remove_file(path) {
                if error.kind() != io::ErrorKind::NotFound {
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    fn write_report(&self, value: Value) -> io::Result<()> {
        let mut report: Report = serde_json::from_value(value)?;
        report.normalize_coverage();
        self.finish(&report)
    }

    /// Commits the last saved counters for scans left active by an unexpected exit.
    pub fn recover_interrupted(&self) {
        if let Err(error) = self.recover() {
            self.note_write_failure(&error);
        }
    }

    fn recover(&self) -> io::Result<()> {
        match fs::symlink_metadata(&self.directory) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "history is not a directory",
                ))
            }
            Err(error) => return Err(error),
        }
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("active")
                || !entry.file_type()?.is_file()
            {
                continue;
            }
            let Some(id) = path
                .file_stem()
                .and_then(|value| value.to_str())
                .filter(|id| valid_id(id))
            else {
                continue;
            };
            match read_report(&path, id) {
                Ok(report) if report.state == TerminalState::Interrupted => {
                    if let Err(error) = self.finish(&report) {
                        self.note_write_failure(&error);
                    }
                }
                Ok(_) => self.note_write_failure(&"unexpected checkpoint state"),
                Err(error) => self.note_write_failure(&error),
            }
        }
        Ok(())
    }

    /// Saves an antivirus checkpoint or terminal report without blocking a Tokio worker.
    pub(crate) async fn record(&self, data: &Value, progress: bool) {
        // Modules bundled before scan reports are still supported.
        if data.get("id").is_none() {
            return;
        }
        let writer = self.clone();
        let data = data.clone();
        match tokio::task::spawn_blocking(move || {
            if progress {
                writer.checkpoint(data)
            } else {
                writer.write_report(data)
            }
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => self.note_write_failure(&error),
            Err(error) => self.note_write_failure(&error),
        }
    }

    fn note_write_failure(&self, error: &dyn std::fmt::Display) {
        self.write_failed.store(true, Ordering::Relaxed);
        warn!(%error, "could not save scan history");
    }

    pub(crate) fn read(&self) -> io::Result<HistoryPage> {
        let mut page = HistoryPage {
            version: 1,
            limit: RETAINED_REPORTS,
            scans: Vec::new(),
            warning: self.write_failed.load(Ordering::Relaxed),
        };
        match fs::symlink_metadata(&self.directory) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(page),
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "history is not a directory",
                ))
            }
            Err(error) => return Err(error),
        }
        for path in self.report_files()?.into_iter().take(RETAINED_REPORTS) {
            let record = read_report(&path, id_from_path(&path).unwrap_or_default());
            match record {
                Ok(report) => page.scans.push(report),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => page.warning = true,
            }
        }
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn profile() -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("avscan-history-{}-{stamp}", std::process::id()))
    }

    fn terminal_report(n: usize) -> Value {
        json!({
            "id": format!("{n}-1-1"), "started_at": "2026-12-07T12:30:45Z",
            "command": "scan.file", "scope": "selected", "path_count": 1,
            "paths": ["/sandbox/example.txt"], "state": "finished",
            "scanned": 1, "flagged": 0, "skipped": 0, "errors": 0, "seconds": 0,
            "partial": false, "truncated": false,
        })
    }

    #[test]
    fn stopped_reports_from_older_versions_are_returned_as_partial() {
        let profile = profile();
        let store = ScanHistory::beside_config(&profile.join("orchestrator.json"));
        fs::create_dir_all(&store.directory).unwrap();
        let mut old = terminal_report(1);
        old["state"] = json!("stopped");
        fs::write(store.directory.join("1-1-1.json"), old.to_string()).unwrap();
        assert!(store.read().unwrap().scans[0].partial);
        fs::remove_dir_all(profile).unwrap();
    }

    #[test]
    fn reports_survive_reopening_and_duplicate_ids_create_one_entry() {
        let profile = profile();
        let config = profile.join("orchestrator.json");
        let store = ScanHistory::beside_config(&config);
        assert!(store.read().unwrap().scans.is_empty());
        store.write_report(terminal_report(1)).unwrap();
        store.write_report(terminal_report(1)).unwrap();
        let page = ScanHistory::beside_config(&config).read().unwrap();
        assert_eq!(page.scans.len(), 1);
        assert_eq!(page.scans[0].paths, ["/sandbox/example.txt"]);
        fs::remove_dir_all(profile).unwrap();
    }

    #[test]
    fn interrupted_scans_keep_the_last_checkpoint_and_terminal_reports_win() {
        let profile = profile();
        let config = profile.join("orchestrator.json");
        let store = ScanHistory::beside_config(&config);
        let mut active = terminal_report(1);
        active["state"] = json!("running");
        active["command"] = json!("scan.full");
        store.checkpoint(active.clone()).unwrap();
        active["scanned"] = json!(17);
        store.checkpoint(active).unwrap();
        assert!(store.read().unwrap().scans.is_empty());
        let mut completed = terminal_report(2);
        completed["command"] = json!("scan.full");
        let mut old_checkpoint = completed.clone();
        old_checkpoint["state"] = json!("running");
        store.checkpoint(old_checkpoint.clone()).unwrap();
        store.write_report(completed).unwrap();
        assert!(!store.directory.join("2-1-1.active").exists());
        // A crash between publishing the terminal file and removing the active file.
        store.checkpoint(old_checkpoint).unwrap();
        let restarted = ScanHistory::beside_config(&config);
        restarted.recover_interrupted();
        restarted.recover_interrupted();
        let page = restarted.read().unwrap();
        assert_eq!(page.scans.len(), 2);
        assert_eq!(page.scans[0].state, TerminalState::Finished);
        assert_eq!(page.scans[1].state, TerminalState::Interrupted);
        assert!(page.scans[1].partial);
        assert_eq!(page.scans[1].scanned, 17);
        assert!(!restarted.directory.join("1-1-1.active").exists());
        fs::remove_dir_all(profile).unwrap();
    }

    #[test]
    fn retention_drops_oldest_and_damaged_entries_raise_a_warning() {
        let profile = profile();
        let store = ScanHistory::beside_config(&profile.join("orchestrator.json"));
        fs::create_dir_all(&store.directory).unwrap();
        for n in 1..=RETAINED_REPORTS {
            fs::write(
                store.directory.join(format!("{n}-1-1.json")),
                terminal_report(n).to_string(),
            )
            .unwrap();
        }
        fs::write(store.directory.join(".uncommitted.pending"), "incomplete").unwrap();
        store
            .write_report(terminal_report(RETAINED_REPORTS + 1))
            .unwrap();
        assert!(!store.directory.join("1-1-1.json").exists());
        let page = store.read().unwrap();
        assert_eq!(page.scans.len(), RETAINED_REPORTS);
        assert_eq!(
            page.scans.first().unwrap().id,
            format!("{}-1-1", RETAINED_REPORTS + 1)
        );
        fs::write(store.directory.join("2-1-1.json"), "invalid json").unwrap();
        assert!(store.read().unwrap().warning);
        let mut bad = terminal_report(9);
        bad["id"] = json!("../bad");
        assert!(store.write_report(bad).is_err());
        fs::remove_dir_all(profile).unwrap();
    }
}
