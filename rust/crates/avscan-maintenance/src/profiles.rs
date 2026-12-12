use crate::files::{self, Budget, Catalogue, IntegrityWatch};
use crate::state::{nonce, State};
use anyhow::{anyhow, ensure, Context, Result};
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const INDEX: &str = "integrity-profiles.json";
const VERSION_PREFIX: &str = "profile-version-";
const KEEP: usize = 5;
const MAX_PROFILES: usize = 32;
const MAX_ROOTS: usize = 16;
const HINT: u8 = 1;
const LOST: u8 = 2;
const DEBOUNCE: Duration = Duration::from_secs(1);

#[derive(Clone, Deserialize, Serialize)]
struct Version {
    id: String,
    saved_at_ms: u64,
    roots: Vec<PathBuf>,
    poll_seconds: u64,
}

#[derive(Clone, Deserialize, Serialize)]
struct Profile {
    name: String,
    active: String,
    versions: Vec<Version>,
}

impl Profile {
    fn active(&self) -> Result<&Version> {
        self.versions
            .iter()
            .find(|version| version.id == self.active)
            .ok_or_else(|| anyhow!("активная версия профиля недоступна"))
    }
}

struct Draft {
    name: String,
    version: Version,
    catalogues: Vec<Catalogue>,
}

struct Observation {
    signs: Arc<AtomicU8>,
    _watcher: Option<RecommendedWatcher>,
    watcher_error: Option<String>,
    caches: Vec<IntegrityWatch>,
    checked: Instant,
    last_result: Option<Value>,
}

impl Observation {
    fn new(roots: &[PathBuf]) -> Self {
        let signs = Arc::new(AtomicU8::new(HINT));
        let events = signs.clone();
        let watcher = (|| {
            let mut watcher =
                notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
                    let hint = match event {
                        Ok(event) if event.need_rescan() => LOST,
                        Ok(event) if !event.kind.is_access() => HINT,
                        Ok(_) => return,
                        Err(_) => LOST,
                    };
                    events.fetch_max(hint, Ordering::Relaxed);
                })?;
            for root in roots {
                watcher.watch(root, RecursiveMode::Recursive)?;
            }
            Ok::<_, notify::Error>(watcher)
        })();
        let (watcher, watcher_error) = match watcher {
            Ok(watcher) => (Some(watcher), None),
            Err(error) => (None, Some(error.to_string())),
        };
        Self {
            signs,
            _watcher: watcher,
            watcher_error,
            caches: roots.iter().map(|_| IntegrityWatch::default()).collect(),
            checked: Instant::now() - DEBOUNCE,
            last_result: None,
        }
    }

    fn due(&self, seconds: u64) -> bool {
        let elapsed = self.checked.elapsed();
        elapsed >= Duration::from_secs(seconds)
            || (elapsed >= DEBOUNCE && self.signs.load(Ordering::Relaxed) != 0)
    }
}

#[derive(Default)]
pub struct Profiles {
    entries: BTreeMap<String, Profile>,
    draft: Option<Draft>,
    watching: BTreeMap<String, Observation>,
}

fn file_name(id: &str) -> Result<String> {
    ensure!(
        !id.is_empty() && id.len() <= 84 && id.bytes().all(|c| c.is_ascii_digit() || c == b'-'),
        "invalid integrity baseline version"
    );
    Ok(format!("{VERSION_PREFIX}{id}.json"))
}

impl Profiles {
    pub fn load(state: &State) -> Result<Self> {
        let entries = state
            .read::<BTreeMap<String, Profile>>(INDEX)?
            .unwrap_or_default();
        ensure!(
            entries.len() <= MAX_PROFILES,
            "invalid integrity profile count"
        );
        let mut names = BTreeSet::new();
        for profile in entries.values() {
            profile.active()?;
            ensure!(
                !profile.versions.is_empty() && profile.versions.len() <= KEEP,
                "invalid profile history"
            );
            for version in &profile.versions {
                names.insert(file_name(&version.id)?);
            }
        }
        for entry in fs::read_dir(&state.directory)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(name) = name.to_str() {
                if name.starts_with(VERSION_PREFIX)
                    && name.ends_with(".json")
                    && !names.contains(name)
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        Ok(Self {
            entries,
            ..Self::default()
        })
    }

    pub fn list(&self) -> Value {
        let profiles: Vec<_> = self
            .entries
            .iter()
            .map(|(key, profile)| {
                let mut value =
                    serde_json::to_value(profile).expect("serializable integrity profile");
                if let Some(watch) = self.watching.get(key) {
                    value["watching"] = json!(true);
                    value["last_result"] = json!(watch.last_result);
                    value["watcher_error"] = json!(watch.watcher_error);
                    value["coverage_gap"] = json!(watch.signs.load(Ordering::Relaxed) == LOST);
                }
                value
            })
            .collect();
        json!({"profiles": profiles})
    }

    pub fn command(
        &mut self,
        command: &str,
        args: &Value,
        state: &State,
        roots: &[PathBuf],
        stop: &AtomicBool,
    ) -> Result<Value> {
        if command == "integrity.profiles" {
            return Ok(self.list());
        }
        let name = args["name"]
            .as_str()
            .map(str::trim)
            .filter(|name| {
                !name.is_empty() && name.len() <= 140 && !name.chars().any(char::is_control)
            })
            .ok_or_else(|| anyhow!("Введите имя профиля."))?;
        let key = name.to_lowercase();
        match command {
            "integrity.profile_prepare" => self.prepare(name, &key, args, state, roots, stop),
            "integrity.profile_commit" => self.commit(&key, args, state, stop),
            "integrity.profile_rollback" => self.rollback(&key, args, state),
            "integrity.profile_check" => {
                let version = self
                    .entries
                    .get(&key)
                    .ok_or_else(|| anyhow!("Профиль не найден."))?
                    .active()?
                    .clone();
                let catalogues = read_catalogues(state, &version)?;
                let roots = validate_roots(&version.roots, roots, state)?;
                let current = files::snapshot_group(&roots, stop)?;
                Ok(combine(name, &catalogues, &current))
            }
            "integrity.profile_watch" => {
                let version = self
                    .entries
                    .get(&key)
                    .ok_or_else(|| anyhow!("Профиль не найден."))?
                    .active()?;
                let roots = validate_roots(&version.roots, roots, state)?;
                self.watching.insert(key, Observation::new(&roots));
                Ok(self.list())
            }
            "integrity.profile_unwatch" => {
                self.watching.remove(&key);
                Ok(self.list())
            }
            _ => Err(anyhow!("Неизвестная команда профиля.")),
        }
    }

    fn prepare(
        &mut self,
        name: &str,
        key: &str,
        args: &Value,
        state: &State,
        allowed: &[PathBuf],
        stop: &AtomicBool,
    ) -> Result<Value> {
        self.draft = None;
        ensure!(
            self.entries.contains_key(key) || self.entries.len() < MAX_PROFILES,
            "Достигнут предел числа профилей."
        );
        let raw: Vec<PathBuf> =
            serde_json::from_value(args["paths"].clone()).context("Выберите папки профиля.")?;
        let roots = validate_roots(&raw, allowed, state)?;
        let poll_seconds = args["poll_seconds"].as_u64().unwrap_or(60);
        ensure!(
            (5..=3600).contains(&poll_seconds),
            "Интервал должен быть от 5 до 3600 секунд."
        );
        let catalogues = files::snapshot_group(&roots, stop)?;
        let previous = self
            .entries
            .get(key)
            .map(|p| p.active().and_then(|v| read_catalogues(state, v)))
            .transpose()?;
        let version = Version {
            id: nonce(),
            saved_at_ms: 0,
            roots,
            poll_seconds,
        };
        let mut review = combine(name, previous.as_deref().unwrap_or(&[]), &catalogues);
        review["state"] = json!("review");
        review["token"] = json!(version.id);
        review["paths"] = json!(version.roots);
        self.draft = Some(Draft {
            name: name.into(),
            version,
            catalogues,
        });
        Ok(review)
    }

    fn commit(
        &mut self,
        key: &str,
        args: &Value,
        state: &State,
        stop: &AtomicBool,
    ) -> Result<Value> {
        let draft = self
            .draft
            .as_ref()
            .filter(|draft| draft.name.to_lowercase() == key && args["token"] == draft.version.id)
            .ok_or_else(|| anyhow!("Подготовьте новый эталон перед подтверждением."))?;
        let mut version = draft.version.clone();
        version.saved_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let mut entries = self.entries.clone();
        let profile = entries.entry(key.into()).or_insert_with(|| Profile {
            name: draft.name.clone(),
            active: String::new(),
            versions: Vec::new(),
        });
        profile.active.clone_from(&version.id);
        profile.versions.insert(0, version.clone());
        let evicted = profile.versions.split_off(KEEP.min(profile.versions.len()));
        ensure!(!stop.load(Ordering::Relaxed), "operation canceled");
        let artifact = file_name(&version.id)?;
        state.write(&artifact, &draft.catalogues, false)?;
        if let Err(error) = state.write(INDEX, &entries, true) {
            let _ = fs::remove_file(state.directory.join(artifact));
            return Err(error);
        }
        self.entries = entries;
        self.draft = None;
        self.watching.remove(key);
        for removed in evicted {
            let _ = fs::remove_file(state.directory.join(file_name(&removed.id)?));
        }
        Ok(self.list())
    }

    fn rollback(&mut self, key: &str, args: &Value, state: &State) -> Result<Value> {
        let mut entries = self.entries.clone();
        let profile = entries
            .get_mut(key)
            .ok_or_else(|| anyhow!("Профиль не найден."))?;
        let id = args["version"].as_str().unwrap_or_default();
        let version = profile
            .versions
            .iter()
            .find(|version| version.id == id)
            .ok_or_else(|| anyhow!("Версия профиля не найдена."))?;
        read_catalogues(state, version)?;
        profile.active = id.into();
        state.write(INDEX, &entries, true)?;
        self.entries = entries;
        self.draft = None;
        self.watching.remove(key);
        Ok(self.list())
    }

    pub fn force_reconciliation(&self) {
        for watch in self.watching.values() {
            watch.signs.fetch_max(LOST, Ordering::Relaxed);
        }
    }

    pub fn has_due(&self) -> bool {
        self.watching.iter().any(|(key, watch)| {
            self.entries[key]
                .active()
                .is_ok_and(|version| watch.due(version.poll_seconds))
        })
    }

    pub fn tick(
        &mut self,
        state: &State,
        allowed: &[PathBuf],
        stop: &AtomicBool,
        announce: impl FnOnce(Value),
    ) -> Option<Value> {
        let (key, watch) = self
            .watching
            .iter_mut()
            .filter(|(key, watch)| {
                self.entries[*key]
                    .active()
                    .is_ok_and(|version| watch.due(version.poll_seconds))
            })
            .min_by_key(|(_, watch)| watch.checked)?;
        let profile = &self.entries[key];
        let version = profile.active().ok()?;
        let hint = watch.signs.swap(0, Ordering::Relaxed);
        let gap = hint == LOST;
        let full = gap || watch.checked.elapsed() >= Duration::from_secs(version.poll_seconds);
        if gap {
            announce(
                json!({"profile": profile.name, "state": "reconciling", "coverage_gap": true}),
            );
        }
        watch.checked = Instant::now();
        let work = (|| -> Result<Value> {
            let roots = validate_roots(&version.roots, allowed, state)?;
            let catalogues = read_catalogues(state, version)?;
            let mut reports = Vec::new();
            let mut budget = Budget::new(stop);
            for ((root, baseline), watch) in roots.iter().zip(&catalogues).zip(&mut watch.caches) {
                reports.push(watch.check_against(baseline, root, &mut budget, full)?);
            }
            Ok(summarize(&profile.name, reports))
        })();
        let mut report = match work {
            Ok(report) => report,
            Err(error) => {
                if gap {
                    watch.signs.fetch_max(LOST, Ordering::Relaxed);
                }
                json!({"profile": profile.name, "state": "incomplete", "message": format!("{error:#}")})
            }
        };
        report["coverage_gap"] = json!(gap || watch.watcher_error.is_some());
        report["reconciled"] = json!(gap && report["state"] != "incomplete");
        if let Some(message) = &watch.watcher_error {
            report["watcher_error"] = json!(message);
        }
        let updated = watch.last_result.as_ref() != Some(&report);
        watch.last_result = Some(report.clone());
        (updated || gap).then_some(report)
    }
}

fn validate_roots(roots: &[PathBuf], allowed: &[PathBuf], state: &State) -> Result<Vec<PathBuf>> {
    ensure!(
        (1..=MAX_ROOTS).contains(&roots.len()),
        "Выберите от 1 до 16 папок."
    );
    let mut verified: Vec<PathBuf> = Vec::new();
    for path in roots {
        let root = files::root(path, allowed, state)?;
        ensure!(
            verified
                .iter()
                .all(|other| !root.starts_with(other) && !other.starts_with(&root)),
            "Папки профиля не должны совпадать или быть вложенными."
        );
        verified.push(root);
    }
    Ok(verified)
}

fn read_catalogues(state: &State, version: &Version) -> Result<Vec<Catalogue>> {
    let files: Vec<Catalogue> = state
        .read(&file_name(&version.id)?)?
        .ok_or_else(|| anyhow!("Эталонные файлы этой версии недоступны."))?;
    ensure!(
        files.len() == version.roots.len()
            && files
                .iter()
                .zip(&version.roots)
                .all(|(stored, root)| stored.root == root.to_string_lossy()),
        "Список папок эталона повреждён."
    );
    Ok(files)
}

fn combine(name: &str, previous: &[Catalogue], current: &[Catalogue]) -> Value {
    let mut reports: Vec<Value> = current
        .iter()
        .map(|snapshot| {
            if let Some(baseline) = previous
                .iter()
                .find(|baseline| baseline.root == snapshot.root)
            {
                files::compare_catalogues(baseline, snapshot)
            } else {
                json!({"root": snapshot.root, "state": "folder_added"})
            }
        })
        .collect();
    reports.extend(
        previous
            .iter()
            .filter(|old| !current.iter().any(|new| old.root == new.root))
            .map(|old| json!({"root": old.root, "state": "folder_removed"})),
    );
    summarize(name, reports)
}

fn summarize(name: &str, reports: Vec<Value>) -> Value {
    let count = |field: &str| {
        reports
            .iter()
            .map(|r| r[field].as_u64().unwrap_or(0))
            .sum::<u64>()
    };
    let differences = count("differences");
    json!({
        "profile": name, "state": if differences == 0 { "verified" } else { "differences" },
        "added": count("added"), "missing": count("missing"), "changed": count("changed"),
        "differences": differences, "folders": reports,
    })
}
