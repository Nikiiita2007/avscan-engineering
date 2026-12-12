//! Reads the two lockfile formats and matches exact releases against local OSV exports.
use crate::osv_index::Index;
use crate::report::{DependencyDetails, Finding, Kind, Report, Severity};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};

const MAX_ARCHIVE: u64 = 512 * 1024 * 1024;
const MAX_ADVISORY: u64 = 1024 * 1024;
const MAX_EXPANDED: u64 = 384 * 1024 * 1024;
pub const MAX_DEPENDENCIES: usize = 50_000;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ecosystem {
    Cargo,
    Npm,
}

impl Ecosystem {
    pub fn name(self) -> &'static str {
        match self {
            Self::Cargo => "crates.io",
            Self::Npm => "npm",
        }
    }
}

#[derive(Default)]
pub struct Lockfiles {
    ecosystems: BTreeSet<Ecosystem>,
    packages: BTreeMap<(Ecosystem, String), BTreeSet<(Version, String)>>,
    count: usize,
}

#[derive(Deserialize)]
struct CargoLock {
    #[serde(default)]
    package: Vec<CargoPackage>,
}

#[derive(Deserialize)]
struct CargoPackage {
    name: String,
    version: String,
    source: Option<String>,
}

impl Lockfiles {
    fn add(&mut self, kind: Ecosystem, name: &str, version: &str, file: &str) -> bool {
        if self.count >= MAX_DEPENDENCIES {
            return false;
        }
        if name.is_empty() || name.len() > 256 || file.len() > 4096 || version.len() > 128 {
            return true;
        }
        if let Ok(version) = Version::parse(version) {
            if self
                .packages
                .entry((kind, name.to_string()))
                .or_default()
                .insert((version, file.to_string()))
            {
                self.count += 1;
            }
        }
        true
    }

    pub fn read(&mut self, kind: Ecosystem, text: &str, file: &str) -> Result<bool, ()> {
        self.ecosystems.insert(kind);
        match kind {
            Ecosystem::Cargo => {
                let lock: CargoLock = toml::from_str(text).map_err(|_| ())?;
                for package in lock.package {
                    let is_crates_io = package.source.as_deref().is_some_and(|source| {
                        matches!(
                            source,
                            "registry+https://github.com/rust-lang/crates.io-index"
                                | "sparse+https://index.crates.io/"
                        )
                    });
                    if is_crates_io && !self.add(kind, &package.name, &package.version, file) {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            Ecosystem::Npm => {
                let lock: Value = serde_json::from_str(text).map_err(|_| ())?;
                let object = lock.as_object().ok_or(())?;
                if let Some(packages) = object.get("packages") {
                    let packages = packages.as_object().ok_or(())?;
                    for (path, info) in packages {
                        let Some(name) = path
                            .strip_prefix("node_modules/")
                            .map(|p| p.rsplit("/node_modules/").next().unwrap_or(p))
                        else {
                            continue;
                        };
                        if !self.add_npm(name, info, file) {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                } else {
                    Ok(self.read_npm_v1(&lock, file))
                }
            }
        }
    }

    fn add_npm(&mut self, name: &str, info: &Value, file: &str) -> bool {
        let local = info["link"] == true
            || info["resolved"].as_str().is_some_and(|url| {
                url.starts_with("file:") || url.starts_with("git+") || url.starts_with("git:")
            });
        if local {
            return true;
        }
        let name = info["name"].as_str().unwrap_or(name);
        info["version"]
            .as_str()
            .is_none_or(|version| self.add(Ecosystem::Npm, name, version, file))
    }

    fn read_npm_v1(&mut self, node: &Value, file: &str) -> bool {
        if let Some(dependencies) = node["dependencies"].as_object() {
            for (name, info) in dependencies {
                if !self.add_npm(name, info, file) || !self.read_npm_v1(info, file) {
                    return false;
                }
            }
        }
        true
    }

    pub fn check(
        &self,
        cache: Option<&Path>,
        index_dir: Option<&Path>,
        deadline: Instant,
        cap: usize,
        report: &mut Report,
    ) {
        report.locked_dependencies = self.count;
        for kind in &self.ecosystems {
            let mut status = DatabaseStatus {
                ecosystem: kind.name(),
                state: "missing",
                file_modified_unix: None,
                newest_advisory_modified: None,
            };
            if let Some(path) = cache.and_then(|cache| database_path(cache, *kind)) {
                status.state = match self.check_archive(
                    (*kind, &path),
                    index_dir,
                    deadline,
                    cap,
                    &mut status,
                    report,
                ) {
                    Ok(Some(true)) => "checked",
                    Ok(Some(false)) => "partial",
                    Ok(None) => "index_required",
                    Err(_) => "error",
                };
            }
            report.advisory_databases.push(status);
        }
    }

    fn check_archive(
        &self,
        source: (Ecosystem, &Path),
        index_dir: Option<&Path>,
        deadline: Instant,
        cap: usize,
        status: &mut DatabaseStatus,
        report: &mut Report,
    ) -> std::io::Result<Option<bool>> {
        let (kind, path) = source;
        if Instant::now() >= deadline {
            return Ok(Some(false));
        }
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > MAX_ARCHIVE {
            return Ok(Some(false));
        }
        status.file_modified_unix = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|age| age.as_secs());
        let Some(index_dir) = index_dir else {
            return Ok(None);
        };
        let Some(index) = Index::load(index_dir, kind, path, &metadata)? else {
            return Ok(None);
        };
        status.newest_advisory_modified = index.newest;
        let mut archive = zip::ZipArchive::new(BufReader::new(file))?;
        let mut bytes = 0;
        let mut complete = index.complete;
        let mut seen = BTreeSet::new();
        let indices: BTreeSet<_> = self
            .packages
            .keys()
            .filter(|(ecosystem, _)| *ecosystem == kind)
            .filter_map(|(_, name)| index.packages.get(name))
            .flatten()
            .copied()
            .collect();
        for index in indices {
            if Instant::now() >= deadline {
                return Ok(Some(false));
            }
            let record = archive.by_index(index)?;
            if record.is_dir() || !record.name().ends_with(".json") {
                continue;
            }
            if record.size() > MAX_ADVISORY || bytes >= MAX_EXPANDED {
                return Ok(Some(false));
            }
            let mut data = Vec::new();
            record
                .take((MAX_ADVISORY + 1).min(MAX_EXPANDED - bytes + 1))
                .read_to_end(&mut data)?;
            bytes += data.len() as u64;
            if data.len() as u64 > MAX_ADVISORY || bytes > MAX_EXPANDED {
                return Ok(Some(false));
            }
            let Ok(advisory) = serde_json::from_slice::<Advisory>(&data) else {
                complete = false;
                continue;
            };
            if advisory.withdrawn.is_some()
                || advisory.id.is_empty()
                || advisory.id.len() > 128
                || !seen.insert(advisory.id.clone())
            {
                continue;
            }
            for affected in &advisory.affected {
                let Some(package) = &affected.package else {
                    continue;
                };
                if package.ecosystem != kind.name() {
                    continue;
                }
                let Some(releases) = self.packages.get(&(kind, package.name.clone())) else {
                    continue;
                };
                for (version, file) in releases {
                    if Instant::now() >= deadline {
                        return Ok(Some(false));
                    }
                    if let Some(fixed) = affected.matches(version) {
                        let package = package.name.as_str();
                        let version = version.to_string();
                        let summary: String = advisory.summary.chars().take(240).collect();
                        let mut finding = Finding::new(
                            Kind::VulnerableDependency,
                            &advisory.id,
                            advisory.severity(),
                            file,
                            1,
                            &format!("{package} {version} — {}. {summary}", advisory.id),
                        );
                        finding.dependency = Some(DependencyDetails {
                            ecosystem: kind.name(),
                            package: package.to_string(),
                            installed_version: version,
                            advisory_id: advisory.id.clone(),
                            fixed_version: fixed,
                        });
                        report.record(finding, cap);
                    }
                }
            }
        }
        Ok(Some(complete))
    }
}

pub fn database_path(cache: &Path, kind: Ecosystem) -> Option<PathBuf> {
    [
        cache.join("osv-scalibr").join(kind.name()).join("all.zip"),
        cache.join(kind.name()).join("all.zip"),
    ]
    .into_iter()
    .find(|p| {
        fs::symlink_metadata(p).is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DatabaseStatus {
    pub ecosystem: &'static str,
    pub state: &'static str,
    pub file_modified_unix: Option<u64>,
    pub newest_advisory_modified: Option<String>,
}

#[derive(Deserialize)]
struct Advisory {
    id: String,

    withdrawn: Option<String>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    affected: Vec<Affected>,
    #[serde(default)]
    database_specific: Value,
}

impl Advisory {
    fn severity(&self) -> Severity {
        match self.database_specific["severity"].as_str() {
            Some("CRITICAL") => Severity::Critical,
            Some("HIGH") => Severity::High,
            Some("LOW") => Severity::Low,
            _ => Severity::Medium,
        }
    }
}

#[derive(Deserialize)]
struct Package {
    ecosystem: String,
    name: String,
}

#[derive(Deserialize)]
struct Affected {
    package: Option<Package>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    ranges: Vec<Range>,
}

impl Affected {
    fn matches(&self, version: &Version) -> Option<Option<String>> {
        let explicit = self
            .versions
            .iter()
            .any(|listed| Version::parse(listed).is_ok_and(|v| version.cmp_precedence(&v).is_eq()));
        let mut affected = explicit;
        for range in &self.ranges {
            if let Some(fix) = range.matches(version) {
                if fix.is_some() {
                    return Some(fix);
                }
                affected = true;
            }
        }
        affected.then_some(None)
    }
}

#[derive(Deserialize)]
struct Range {
    #[serde(rename = "type")]
    kind: String,
    events: Vec<Boundary>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Boundary {
    Introduced(String),
    Fixed(String),
    LastAffected(String),
    Limit(String),
}

impl Range {
    fn matches(&self, version: &Version) -> Option<Option<String>> {
        if !matches!(self.kind.as_str(), "SEMVER" | "ECOSYSTEM") {
            return None;
        }
        let mut active = false;
        for boundary in &self.events {
            let compare = |v: &str| Version::parse(v).ok().map(|v| version.cmp_precedence(&v));
            match boundary {
                Boundary::Introduced(v) => active = v == "0" || compare(v)? != Ordering::Less,
                Boundary::Fixed(v) => {
                    if active && compare(v)?.is_lt() {
                        return Some(Some(v.clone()));
                    }
                    active = false;
                }
                Boundary::LastAffected(v) => {
                    if active && !compare(v)?.is_gt() {
                        return Some(None);
                    }
                    active = false;
                }
                Boundary::Limit(v) => {
                    if active && compare(v)?.is_lt() {
                        return Some(None);
                    }
                    active = false;
                }
            }
        }
        active.then_some(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::Duration;

    #[test]
    fn exact_cargo_and_npm_releases_match_the_local_advisory_only() {
        let dir = crate::test_util::TempDir::new("osv_cache");
        for ecosystem in [Ecosystem::Cargo, Ecosystem::Npm] {
            let location = dir.path().join(ecosystem.name());
            fs::create_dir(&location).unwrap();
            let mut zip = zip::ZipWriter::new(File::create(location.join("all.zip")).unwrap());
            zip.start_file("TEST-1.json", zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(serde_json::json!({
                "id": "TEST-1","modified":"2026-01-01T00:00:00Z",
                "affected": [{"package":{"ecosystem":ecosystem.name(),"name":"example-core"},
                    "ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.0"}]}]}]
            }).to_string().as_bytes()).unwrap();
            zip.finish().unwrap();
        }
        let mut lockfiles = Lockfiles::default();
        lockfiles
            .read(
                Ecosystem::Cargo,
                r#"
[[package]]
name = "example-core"
version = "1.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#,
                "Cargo.lock",
            )
            .unwrap();
        lockfiles
            .read(
                Ecosystem::Npm,
                r#"{"packages":{"node_modules/example-core":{"version":"1.2.0"},
          "node_modules/other/node_modules/example-core":{"version":"1.1.4"}}}"#,
                "package-lock.json",
            )
            .unwrap();
        let index = dir.path().join("indexes");
        crate::osv_index::prepare(
            &index,
            dir.path(),
            &std::sync::atomic::AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        let mut report = Report::default();
        lockfiles.check(
            Some(dir.path()),
            Some(&index),
            Instant::now() + Duration::from_secs(5),
            500,
            &mut report,
        );
        assert_eq!(report.locked_dependencies, 3);
        assert_eq!(report.findings.len(), 2);
        assert!(report
            .advisory_databases
            .iter()
            .all(|db| db.state == "checked"));
        assert!(report.findings.iter().all(|item| item
            .dependency
            .as_ref()
            .unwrap()
            .fixed_version
            .as_deref()
            == Some("1.2.0")));
    }
}
