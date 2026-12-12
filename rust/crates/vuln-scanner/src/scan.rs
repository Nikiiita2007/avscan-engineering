//! File discovery and dispatch: walks paths and runs the right checks per file.

use crate::osv::{Ecosystem, Lockfiles};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::report::Report;
use crate::{dockerfile, manifests, secrets};

/// Limits of one scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOptions {
    pub max_depth: usize,
    pub max_file_bytes: u64,
    pub max_findings: usize,
    pub max_files: usize,
    pub max_entries: usize,
    pub max_seconds: u64,
    pub osv_directory: Option<PathBuf>,
    pub osv_index_directory: Option<PathBuf>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_depth: 8,
            max_file_bytes: 1024 * 1024,
            max_findings: 500,
            max_files: 10_000,
            max_entries: 50_000,
            max_seconds: 20,
            osv_directory: None,
            osv_index_directory: None,
        }
    }
}

enum FileKind {
    Dockerfile,
    PackageJson,
    Requirements,
    Lockfile(Ecosystem),
    Config,
}

fn classify(name: &str) -> Option<FileKind> {
    let lower = name.to_ascii_lowercase();
    if lower == "dockerfile" || lower.starts_with("dockerfile.") || lower.ends_with(".dockerfile") {
        return Some(FileKind::Dockerfile);
    }
    if lower == "cargo.lock" {
        return Some(FileKind::Lockfile(Ecosystem::Cargo));
    }
    if lower == "package-lock.json" {
        return Some(FileKind::Lockfile(Ecosystem::Npm));
    }
    if lower == "package.json" {
        return Some(FileKind::PackageJson);
    }
    if lower.starts_with("requirements") && lower.ends_with(".txt") {
        return Some(FileKind::Requirements);
    }
    if lower == ".env" || lower.starts_with(".env.") {
        return Some(FileKind::Config);
    }
    let config = Some(FileKind::Config);
    match Path::new(&lower).extension().and_then(|e| e.to_str()) {
        Some("yml" | "yaml" | "ini" | "cfg" | "conf" | "toml") => config,
        _ => None,
    }
}

fn is_skipped_dir_name(name: &str) -> bool {
    if name == ".git" || name == "node_modules" || name == "target" {
        return true;
    }
    name == ".venv" || name == "venv" || name == "__pycache__"
}

struct Walk<'a> {
    options: &'a ScanOptions,
    deadline: Instant,
    report: Report,
    lockfiles: Lockfiles,
}

impl Walk<'_> {
    fn stop(&mut self, reason: &'static str) {
        self.report.truncated = true;
        self.report.stop_reason.get_or_insert(reason);
    }

    fn has_time(&mut self) -> bool {
        if Instant::now() >= self.deadline {
            self.stop("time_budget");
        }
        self.report.stop_reason.is_none()
    }

    fn scan_file(&mut self, path: &Path) {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let Some(kind) = classify(name) else { return };
        if self.report.scanned_files >= self.options.max_files {
            self.stop("file_budget");
            return;
        }
        let limit = if matches!(kind, FileKind::Lockfile(_)) {
            8 * 1024 * 1024
        } else {
            self.options.max_file_bytes
        };
        let mut bytes = Vec::new();
        if File::open(path)
            .and_then(|file| file.take(limit.saturating_add(1)).read_to_end(&mut bytes))
            .is_err()
            || bytes.len() as u64 > limit
        {
            self.report.skipped_files += 1;
            return;
        }
        let text = String::from_utf8_lossy(&bytes);
        let shown = path.display().to_string();
        self.report.scanned_files += 1;
        let findings = match kind {
            FileKind::Dockerfile => dockerfile::analyze(&text, &shown),
            FileKind::PackageJson => manifests::analyze_package_json(&text, &shown),
            FileKind::Requirements => manifests::analyze_requirements(&text, &shown),
            FileKind::Lockfile(ecosystem) => {
                match self.lockfiles.read(ecosystem, &text, &shown) {
                    Ok(true) => {}
                    Ok(false) => self.stop("dependency_budget"),
                    Err(()) => self.report.rejected_lockfiles += 1,
                }
                return;
            }
            FileKind::Config => Vec::new(),
        };
        for finding in findings {
            self.report.record(finding, self.options.max_findings);
        }
        if self.has_time() {
            for finding in secrets::scan_text(&text, &shown) {
                self.report.record(finding, self.options.max_findings);
            }
        }
    }

    fn visit(&mut self, path: &Path, depth: usize) {
        if !self.has_time() {
            return;
        }
        if self.report.visited_entries >= self.options.max_entries {
            self.stop("entry_budget");
            return;
        }
        self.report.visited_entries += 1;
        let Ok(meta) = fs::symlink_metadata(path) else {
            self.report.skipped_files += 1;
            return;
        };
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x400 != 0 {
                self.report.skipped_files += 1;
                return;
            }
        }
        if meta.file_type().is_symlink() {
            self.report.skipped_files += 1;
            return;
        }
        if meta.is_file() {
            self.scan_file(path);
            return;
        }
        if !meta.is_dir() {
            return;
        }
        if depth >= self.options.max_depth {
            self.report.skipped_files += 1;
            return;
        }
        let Ok(entries) = fs::read_dir(path) else {
            self.report.skipped_files += 1;
            return;
        };
        for entry in entries {
            if !self.has_time() {
                break;
            }
            match entry {
                Ok(entry) => {
                    let child = entry.path();
                    let name = entry.file_name();
                    if name.to_str().is_some_and(is_skipped_dir_name)
                        && entry.file_type().is_ok_and(|t| t.is_dir())
                    {
                        if self.report.visited_entries == self.options.max_entries {
                            self.stop("entry_budget");
                            break;
                        }
                        self.report.visited_entries += 1;
                        continue;
                    }
                    self.visit(&child, depth + 1);
                }
                Err(_) => {
                    if self.report.visited_entries == self.options.max_entries {
                        self.stop("entry_budget");
                        break;
                    }
                    self.report.visited_entries += 1;
                    self.report.skipped_files += 1;
                }
            }
        }
    }
}

/// Scans files and directories and returns the finished report.
pub fn scan_paths(paths: &[PathBuf], options: &ScanOptions) -> Report {
    let mut walk = Walk {
        options,
        deadline: Instant::now() + Duration::from_secs(options.max_seconds.min(20)),
        report: Report::default(),
        lockfiles: Lockfiles::default(),
    };
    for path in paths {
        if !walk.has_time() {
            break;
        }
        walk.visit(path, 0);
    }
    walk.lockfiles.check(
        options.osv_directory.as_deref(),
        options.osv_index_directory.as_deref(),
        walk.deadline,
        options.max_findings,
        &mut walk.report,
    );
    walk.report.sort_retained();
    walk.report
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempDir;

    const DOCKERFILE: &str = "FROM ubuntu:16.04\nRUN curl -sSL https://x.example/i.sh | sh\n";
    const PACKAGE_JSON: &str = "{\"dependencies\": {\"lodash\": \"^4.17.20\"}}";
    const REQUIREMENTS: &str = "requests==2.25.0\n";

    fn rules(report: &Report) -> Vec<&str> {
        report.findings.iter().map(|f| f.rule.as_str()).collect()
    }

    #[test]
    fn file_and_entry_budgets_mark_incomplete_reports() {
        let dir = TempDir::new("scan_budgets");
        dir.write("a.yml", "name: example");
        dir.write("b.yml", "name: example");
        let roots = [dir.path().to_path_buf()];
        let files = scan_paths(
            &roots,
            &ScanOptions {
                max_files: 1,
                ..ScanOptions::default()
            },
        );
        assert_eq!(files.scanned_files, 1);
        assert!(files.truncated);
        assert_eq!(files.stop_reason, Some("file_budget"));
        let entries = scan_paths(
            &roots,
            &ScanOptions {
                max_entries: 2,
                ..ScanOptions::default()
            },
        );
        assert_eq!(entries.visited_entries, 2);
        assert!(entries.truncated);
        assert_eq!(entries.stop_reason, Some("entry_budget"));
    }

    #[test]
    fn scans_known_files_and_skips_vendored_dirs() {
        let dir = TempDir::new("scan_known");
        dir.write("Dockerfile", DOCKERFILE);
        dir.write("app/package.json", PACKAGE_JSON);
        dir.write("app/requirements.txt", REQUIREMENTS);
        dir.write("app/node_modules/x/package.json", PACKAGE_JSON);
        dir.write("notes.txt", "nothing to see");
        let report = scan_paths(&[dir.path().to_path_buf()], &ScanOptions::default());
        assert_eq!(report.scanned_files, 3);
        let found = rules(&report);
        assert!(found.contains(&"docker-eol-image"));
        assert!(found.contains(&"docker-pipe-to-shell"));
        assert!(found.contains(&"CVE-2021-23337"));
        assert!(found.contains(&"CVE-2023-32681"));
        assert_eq!(found.iter().filter(|r| **r == "CVE-2021-23337").count(), 1);
        assert!(report.has_serious());
    }

    #[test]
    fn finds_secrets_in_config_files() {
        let dir = TempDir::new("scan_secrets");
        dir.write(".env", "DB_PASSWORD=Zx9fQ2mLp7Vb\n");
        dir.write("config/app.yml", "api_key: Qw3rT7yU1oPz\n");
        let report = scan_paths(&[dir.path().to_path_buf()], &ScanOptions::default());
        assert_eq!(report.scanned_files, 2);
        assert_eq!(report.findings.len(), 2);
        assert!(report
            .findings
            .iter()
            .all(|f| f.rule == "generic-credential"));
    }

    #[test]
    fn respects_size_and_depth_limits() {
        let dir = TempDir::new("scan_limits");
        dir.write("Dockerfile", DOCKERFILE);
        dir.write("a/b/Dockerfile", DOCKERFILE);
        let mut options = ScanOptions {
            max_file_bytes: 10,
            ..ScanOptions::default()
        };
        let report = scan_paths(&[dir.path().to_path_buf()], &options);
        assert_eq!(report.scanned_files, 0);
        assert_eq!(report.skipped_files, 2);
        options.max_file_bytes = 1024;
        options.max_depth = 1;
        let report = scan_paths(&[dir.path().to_path_buf()], &options);
        assert_eq!(report.scanned_files, 1);
    }

    #[test]
    fn missing_paths_are_counted_as_skipped() {
        let missing = PathBuf::from("definitely/missing/path");
        let report = scan_paths(&[missing], &ScanOptions::default());
        assert_eq!(report.skipped_files, 1);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn findings_are_capped() {
        let dir = TempDir::new("scan_cap");
        dir.write("Dockerfile", DOCKERFILE);
        let options = ScanOptions {
            max_findings: 1,
            ..ScanOptions::default()
        };
        let report = scan_paths(&[dir.path().to_path_buf()], &options);
        assert_eq!(report.findings.len(), 1);
        assert!(report.truncated);
        assert!(report.summary.high >= 1);
    }

    #[test]
    fn classifies_file_names() {
        assert!(matches!(classify("Dockerfile"), Some(FileKind::Dockerfile)));
        assert!(matches!(
            classify("app.dockerfile"),
            Some(FileKind::Dockerfile)
        ));
        assert!(matches!(
            classify("requirements-dev.txt"),
            Some(FileKind::Requirements)
        ));
        assert!(matches!(classify(".env.local"), Some(FileKind::Config)));
        assert!(classify("main.rs").is_none());
    }
}
