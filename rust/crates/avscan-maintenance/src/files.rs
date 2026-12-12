use crate::state::{is_link, nonce, State};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const MAX_ENTRIES: usize = 25_000;
const MAX_DEPTH: usize = 64;
const MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_NAMES: usize = 2 * 1024 * 1024;
const MAX_SAMPLES: usize = 24;
const RESTORE_COUNT: usize = 3;
const MAX_RESTORE_FILE: u64 = 8 * 1024 * 1024;
const MAX_REFERENCES: usize = 32;
const MAX_RESTORES: usize = 20;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Fingerprint {
    bytes: u64,
    sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Catalogue {
    version: u8,
    pub root: String,
    files: BTreeMap<String, Fingerprint>,
    skipped_links: usize,
}

pub struct Budget<'a> {
    stop: &'a AtomicBool,
    deadline: Option<Instant>,
    remaining_bytes: u64,
    restore_file_limit: u64,
    bytes_read: u64,
    next_update: Instant,
    progress: Option<&'a mut dyn FnMut(u64)>,
    visited: usize,
    names: usize,
}

impl<'a> Budget<'a> {
    pub fn new(stop: &'a AtomicBool) -> Self {
        Self {
            stop,
            deadline: Some(Instant::now() + Duration::from_secs(22)),
            remaining_bytes: MAX_BYTES,
            restore_file_limit: MAX_RESTORE_FILE,
            bytes_read: 0,
            next_update: Instant::now(),
            progress: None,
            visited: 0,
            names: 0,
        }
    }

    fn background(stop: &'a AtomicBool) -> Self {
        Self {
            deadline: None,
            remaining_bytes: u64::MAX,
            ..Self::new(stop)
        }
    }

    pub fn check(&self) -> Result<()> {
        ensure!(!self.stop.load(Ordering::Relaxed), "operation canceled");
        ensure!(
            self.deadline
                .is_none_or(|deadline| Instant::now() < deadline),
            "operation deadline reached"
        );
        Ok(())
    }

    fn visit(&mut self, metadata_name: usize) -> Result<()> {
        self.check()?;
        self.visited += 1;
        self.names += metadata_name;
        ensure!(
            self.visited <= MAX_ENTRIES && self.names <= MAX_NAMES,
            "catalogue entry or name limit reached"
        );
        Ok(())
    }

    fn consume(&mut self, size: usize) -> Result<()> {
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(size as u64)
            .ok_or_else(|| anyhow!("scan byte budget exhausted"))?;
        self.bytes_read += size as u64;
        if let Some(progress) = &mut self.progress {
            let now = Instant::now();
            if now >= self.next_update {
                progress(self.bytes_read);
                self.next_update = now + Duration::from_secs(1);
            }
        }
        Ok(())
    }
}

pub fn requested_root(args: &Value, allowed: &[PathBuf], state: &State) -> Result<PathBuf> {
    let paths = args
        .get("paths")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("provide one directory in paths"))?;
    ensure!(paths.len() == 1, "provide exactly one directory");
    let path = paths[0]
        .as_str()
        .filter(|value| !value.is_empty() && value.len() <= 4096)
        .ok_or_else(|| anyhow!("invalid directory"))?;
    root(Path::new(path), allowed, state)
}

pub fn root(path: &Path, allowed: &[PathBuf], state: &State) -> Result<PathBuf> {
    ensure!(path.is_absolute(), "use an absolute directory path");
    let meta = fs::symlink_metadata(path).context("inspecting selected directory")?;
    ensure!(
        meta.is_dir() && !is_link(&meta),
        "select an ordinary directory"
    );
    let root = avscan_module_kit::check_paths(&[path.to_path_buf()], allowed)
        .map_err(anyhow::Error::msg)?
        .remove(0);
    ensure!(
        !root.starts_with(&state.directory) && !state.directory.starts_with(&root),
        "the selected directory overlaps module state"
    );
    ensure!(root.to_str().is_some(), "directory name is not valid UTF-8");
    Ok(root)
}

fn relative_name(root: &Path, path: &Path) -> Result<String> {
    let rel = path.strip_prefix(root)?;
    let names = rel
        .components()
        .map(|component| match component {
            Component::Normal(name) => name
                .to_str()
                .filter(|text| !text.contains([':', '/', '\\'])),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| anyhow!("unsupported file name"))?;
    let joined = names.join("/");
    ensure!(
        !joined.is_empty() && joined.len() <= 2048,
        "relative file name is too long"
    );
    Ok(joined)
}

fn resolve_relative(root: &Path, name: &str) -> Result<PathBuf> {
    ensure!(
        !name.is_empty() && name.len() <= 2048,
        "invalid catalogue path"
    );
    let mut path = root.to_path_buf();
    for piece in name.split('/') {
        ensure!(
            !piece.is_empty()
                && piece != "."
                && piece != ".."
                && !piece.contains([':', '\\', '\0']),
            "invalid catalogue path"
        );
        path.push(piece);
        let metadata = fs::symlink_metadata(&path)?;
        ensure!(!is_link(&metadata), "catalogue path points to a link");
    }
    ensure!(
        fs::canonicalize(&path)?.starts_with(root),
        "file moved outside the selected root"
    );
    Ok(path)
}

fn open_input(path: &Path, root: &Path) -> Result<(File, fs::Metadata)> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(not(windows))]
    {
        let metadata = fs::symlink_metadata(path)?;
        ensure!(
            metadata.is_file() && !is_link(&metadata),
            "selected input is not a regular file"
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let before = file.metadata()?;
    ensure!(before.is_file() && !is_link(&before), "file type changed");
    verify_opened_path(&file, path, root)?;
    Ok((file, before))
}

fn hash_file(
    path: &Path,
    root: &Path,
    budget: &mut Budget<'_>,
    copy: Option<&mut File>,
) -> Result<Fingerprint> {
    let (file, before) = open_input(path, root)?;
    read_fingerprint(file, &before, budget, copy)
}

fn read_fingerprint(
    mut file: File,
    before: &fs::Metadata,
    budget: &mut Budget<'_>,
    mut copy: Option<&mut File>,
) -> Result<Fingerprint> {
    if copy.is_some() && before.len() > budget.restore_file_limit {
        bail!("sample file exceeds the restore size limit");
    }
    ensure!(
        before.len() <= budget.remaining_bytes,
        "scan byte budget exhausted"
    );
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    let mut bytes = 0_u64;
    loop {
        budget.check()?;
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        budget.consume(count)?;
        bytes += count as u64;
        ensure!(bytes <= before.len(), "file grew during reading");
        hash.update(&buffer[..count]);
        if let Some(output) = &mut copy {
            output.write_all(&buffer[..count])?;
        }
    }
    let after = file.metadata()?;
    ensure!(
        bytes == before.len()
            && after.len() == before.len()
            && after.modified()? == before.modified()?,
        "file changed during reading"
    );
    Ok(Fingerprint {
        bytes,
        sha256: format!("{:x}", hash.finalize()),
    })
}

#[cfg(windows)]
fn verify_opened_path(file: &File, _: &Path, root: &Path) -> Result<()> {
    use std::ffi::OsString;
    use std::os::windows::{ffi::OsStringExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED, VOLUME_NAME_DOS,
    };

    let handle = file.as_raw_handle();
    let flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
    let mut buffer = vec![0_u16; 512];
    // Both calls supply the actual capacity in UTF-16 code units.
    let mut length = unsafe {
        GetFinalPathNameByHandleW(handle, buffer.as_mut_ptr(), buffer.len() as u32, flags)
    } as usize;
    if length >= buffer.len() {
        ensure!(length <= 32_768, "resolved path exceeds the size limit");
        buffer.resize(length + 1, 0);
        length = unsafe {
            GetFinalPathNameByHandleW(handle, buffer.as_mut_ptr(), buffer.len() as u32, flags)
        } as usize;
    }
    if length == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    ensure!(length < buffer.len(), "resolved path changed");
    let resolved = PathBuf::from(OsString::from_wide(&buffer[..length]));
    ensure!(
        resolved.starts_with(root),
        "opened file is outside the selected root"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_opened_path(file: &File, _: &Path, root: &Path) -> Result<()> {
    use std::os::fd::AsRawFd;
    let opened = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    ensure!(
        opened.starts_with(root),
        "opened file is outside the selected root"
    );
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux")))]
fn verify_opened_path(_: &File, path: &Path, root: &Path) -> Result<()> {
    ensure!(
        fs::canonicalize(path)?.starts_with(root),
        "file moved outside the selected root"
    );
    Ok(())
}

pub fn snapshot(root: &Path, stop: &AtomicBool) -> Result<Catalogue> {
    visit_files(root, &mut Budget::new(stop), |_, path, _, budget| {
        hash_file(path, root, budget, None)
    })
}

pub fn snapshot_group(roots: &[PathBuf], stop: &AtomicBool) -> Result<Vec<Catalogue>> {
    let budget = &mut Budget::new(stop);
    roots
        .iter()
        .map(|root| {
            visit_files(root, budget, |_, path, _, budget| {
                hash_file(path, root, budget, None)
            })
        })
        .collect()
}

fn visit_files(
    root: &Path,
    budget: &mut Budget<'_>,
    mut visit: impl FnMut(&str, &Path, &fs::Metadata, &mut Budget<'_>) -> Result<Fingerprint>,
) -> Result<Catalogue> {
    let mut files = BTreeMap::new();
    let mut skipped_links = 0;
    let mut directories = vec![fs::read_dir(root)?];
    while let Some(directory) = directories.last_mut() {
        budget.check()?;
        let Some(entry) = directory.next().transpose()? else {
            directories.pop();
            continue;
        };
        let path = entry.path();
        let name = relative_name(root, &path)?;
        budget.visit(name.len())?;
        let metadata = fs::symlink_metadata(&path)?;
        if is_link(&metadata) || !(metadata.is_dir() || metadata.is_file()) {
            skipped_links += 1;
            continue;
        }
        if metadata.is_dir() {
            ensure!(
                fs::canonicalize(&path)?.starts_with(root),
                "directory moved outside the selected root"
            );
            ensure!(
                directories.len() < MAX_DEPTH,
                "directory depth limit reached"
            );
            directories.push(fs::read_dir(path)?);
        } else {
            let fingerprint = visit(&name, &path, &metadata, budget)?;
            files.insert(name, fingerprint);
        }
    }
    Ok(Catalogue {
        version: 1,
        root: root.display().to_string(),
        files,
        skipped_links,
    })
}

fn catalogue_name(root: &Path) -> String {
    format!(
        "catalogue-{:x}.json",
        Sha256::digest(root.to_string_lossy().as_bytes())
    )
}

fn check_artifact_limit(state: &State, prefix: &str, limit: usize) -> Result<()> {
    let mut count = 0;
    for entry in fs::read_dir(&state.directory)? {
        if entry?.file_name().to_string_lossy().starts_with(prefix) {
            count += 1;
            ensure!(
                count < limit,
                "profile limit reached for {prefix} artifacts"
            );
        }
    }
    Ok(())
}

pub fn capture(state: &State, root: &Path, stop: &AtomicBool) -> Result<Value> {
    let name = catalogue_name(root);
    ensure!(
        !state.directory.join(&name).exists(),
        "an immutable reference already exists for this directory"
    );
    check_artifact_limit(state, "catalogue-", MAX_REFERENCES)?;
    save_capture(state, &name, snapshot(root, stop)?, stop)
}

fn save_capture(
    state: &State,
    name: &str,
    catalogue: Catalogue,
    stop: &AtomicBool,
) -> Result<Value> {
    ensure!(
        !catalogue.files.is_empty(),
        "the directory has no regular files"
    );
    ensure!(!stop.load(Ordering::Relaxed), "operation canceled");
    state.write(name, &catalogue, false)?;
    Ok(json!({
        "state": "captured", "root": catalogue.root, "files": catalogue.files.len(),
        "skipped_links": catalogue.skipped_links,
    }))
}

pub fn load(state: &State, root: &Path) -> Result<Catalogue> {
    let catalogue: Catalogue = state
        .read(&catalogue_name(root))?
        .ok_or_else(|| anyhow!("create a reference for this directory first"))?;
    ensure!(
        catalogue.version == 1
            && catalogue.root == root.to_string_lossy()
            && catalogue.files.len() <= MAX_ENTRIES,
        "invalid catalogue"
    );
    Ok(catalogue)
}

#[derive(Default)]
struct ChangeSummary {
    added: usize,
    changed: usize,
    missing: usize,
    samples: Vec<Value>,
    fingerprint: Sha256,
}

impl ChangeSummary {
    fn record(&mut self, kind: &str, path: &str, file: &Fingerprint) {
        self.fingerprint.update(kind.as_bytes());
        self.fingerprint.update((path.len() as u64).to_le_bytes());
        self.fingerprint.update(path.as_bytes());
        self.fingerprint.update(file.sha256.as_bytes());
        if self.samples.len() < MAX_SAMPLES {
            self.samples.push(json!({"kind": kind, "path": path}));
        }
    }
}

pub fn compare(state: &State, root: &Path, stop: &AtomicBool) -> Result<Value> {
    Ok(compare_catalogues(
        &load(state, root)?,
        &snapshot(root, stop)?,
    ))
}

pub fn compare_catalogues(baseline: &Catalogue, current: &Catalogue) -> Value {
    let mut changes = ChangeSummary::default();
    for (name, file) in &current.files {
        match baseline.files.get(name) {
            None => {
                changes.added += 1;
                changes.record("added", name, file);
            }
            Some(expected) if expected != file => {
                changes.changed += 1;
                changes.record("changed", name, file);
            }
            _ => {}
        }
    }
    for (name, file) in &baseline.files {
        if !current.files.contains_key(name) {
            changes.missing += 1;
            changes.record("missing", name, file);
        }
    }
    let differences = changes.added + changes.changed + changes.missing;
    json!({
        "state": if differences == 0 { "verified" } else { "differences" },
        "root": current.root, "files": current.files.len(), "skipped_links": current.skipped_links,
        "added": changes.added, "changed": changes.changed, "missing": changes.missing,
        "differences": differences, "changes": changes.samples,
        "change_fingerprint": format!("{:x}", changes.fingerprint.finalize()),
    })
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
struct FileStamp {
    size: u64,
    modified: std::time::SystemTime,
    #[cfg(target_os = "linux")]
    identity: (u64, u64, i64, i64),
    #[cfg(windows)]
    created: u64,
    #[cfg(windows)]
    change_info: Option<(i64, u64, [u8; 16])>,
}

impl FileStamp {
    fn from_metadata(metadata: &fs::Metadata) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        use std::os::linux::fs::MetadataExt;
        #[cfg(target_os = "linux")]
        use std::os::unix::fs::MetadataExt as UnixMetadataExt;
        #[cfg(windows)]
        use std::os::windows::fs::MetadataExt;
        Ok(Self {
            size: metadata.len(),
            modified: metadata.modified()?,
            #[cfg(target_os = "linux")]
            identity: (
                metadata.st_dev(),
                metadata.st_ino(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ),
            #[cfg(windows)]
            created: metadata.creation_time(),
            #[cfg(windows)]
            change_info: None,
        })
    }
    fn for_open_file(_file: &File, metadata: &fs::Metadata) -> io::Result<Option<Self>> {
        let stamp = Self::from_metadata(metadata)?;
        #[cfg(windows)]
        {
            use std::{mem::size_of, os::windows::io::AsRawHandle};
            use windows_sys::Win32::Storage::FileSystem::{
                FileBasicInfo, FileIdInfo, GetFileInformationByHandleEx, FILE_BASIC_INFO,
                FILE_ID_INFO,
            };

            let handle = _file.as_raw_handle();
            let mut basic = FILE_BASIC_INFO::default();
            let mut identity = FILE_ID_INFO::default();
            // The structure and size passed to each call match its information class.
            let has_basic = unsafe {
                GetFileInformationByHandleEx(
                    handle,
                    FileBasicInfo,
                    (&mut basic as *mut FILE_BASIC_INFO).cast(),
                    size_of::<FILE_BASIC_INFO>() as u32,
                )
            } != 0;
            let has_identity = unsafe {
                GetFileInformationByHandleEx(
                    handle,
                    FileIdInfo,
                    (&mut identity as *mut FILE_ID_INFO).cast(),
                    size_of::<FILE_ID_INFO>() as u32,
                )
            } != 0;
            if !has_basic || !has_identity || basic.ChangeTime == 0 {
                return Ok(None);
            }
            let mut stamp = stamp;
            stamp.change_info = Some((
                basic.ChangeTime,
                identity.VolumeSerialNumber,
                identity.FileId.Identifier,
            ));
            Ok(Some(stamp))
        }
        #[cfg(not(windows))]
        Ok(Some(stamp))
    }
}

#[derive(Clone, Deserialize, Serialize)]
struct ObservedFile {
    stamp: FileStamp,
    fingerprint: Fingerprint,
}

type Observations = BTreeMap<String, ObservedFile>;

#[derive(Default)]
pub struct IntegrityWatch {
    runs: u8,
    observations: Observations,
}

impl IntegrityWatch {
    pub fn check(
        &mut self,
        state: &State,
        root: &Path,
        stop: &AtomicBool,
        force_full: bool,
    ) -> Result<Value> {
        let baseline = load(state, root)?;
        self.check_against(&baseline, root, &mut Budget::new(stop), force_full)
    }

    pub fn check_against(
        &mut self,
        baseline: &Catalogue,
        root: &Path,
        budget: &mut Budget<'_>,
        force_full: bool,
    ) -> Result<Value> {
        let full = force_full || self.runs == 0;
        let mut next = BTreeMap::new();
        let mut hashed = 0;
        let current = visit_files(root, budget, |name, path, metadata, budget| {
            let stamp = FileStamp::from_metadata(metadata)?;
            let previous = if full {
                None
            } else {
                self.observations
                    .remove(name)
                    .filter(|entry| entry.stamp == stamp)
            };
            let fingerprint = if let Some(previous) = previous {
                previous.fingerprint
            } else {
                // Invalidate a stale observation even if this pass fails later.
                self.observations.remove(name);
                hashed += 1;
                hash_file(path, root, budget, None)?
            };
            next.insert(
                name.to_string(),
                ObservedFile {
                    stamp,
                    fingerprint: fingerprint.clone(),
                },
            );
            Ok(fingerprint)
        })?;
        self.observations = next;
        self.runs = (self.runs + 1) % 10;
        let mut report = compare_catalogues(baseline, &current);
        report["full_hash_pass"] = json!(full);
        report["hashed_files"] = json!(hashed);
        Ok(report)
    }
}

#[derive(Deserialize, Serialize)]
struct BackupCheckpoint {
    root: PathBuf,
    files: Observations,
}

pub const VERIFY_CHECKPOINT: &str = "verify-progress.json";

pub fn backup_background(
    state: &State,
    root: &Path,
    capture: bool,
    stop: &AtomicBool,
    mut progress: impl FnMut(usize, usize),
) -> Result<Value> {
    let target = catalogue_name(root);
    let baseline = if capture {
        ensure!(
            !state.directory.join(&target).exists(),
            "an immutable reference already exists for this directory"
        );
        check_artifact_limit(state, "catalogue-", MAX_REFERENCES)?;
        None
    } else {
        Some(load(state, root)?)
    };
    let work_file = if capture {
        "catalog-progress.json"
    } else {
        VERIFY_CHECKPOINT
    };
    let mut saved: BackupCheckpoint = state
        .read(work_file)?
        .filter(|work: &BackupCheckpoint| work.root == root && work.files.len() <= MAX_ENTRIES)
        .unwrap_or_else(|| BackupCheckpoint {
            root: root.into(),
            files: BTreeMap::new(),
        });
    let mut last_flush = Instant::now();
    let mut checked = 0;
    let mut reused = 0;
    let scan = visit_files(
        root,
        &mut Budget::background(stop),
        |name, path, _, budget| {
            let (file, metadata) = open_input(path, root)?;
            let stamp = FileStamp::for_open_file(&file, &metadata)?;
            let fingerprint = match saved
                .files
                .get(name)
                .filter(|entry| Some(&entry.stamp) == stamp.as_ref())
            {
                Some(entry) => {
                    reused += 1;
                    entry.fingerprint.clone()
                }
                None => {
                    let fingerprint = read_fingerprint(file, &metadata, budget, None)?;
                    if let Some(stamp) = stamp.filter(|_| {
                        saved.files.len() < MAX_ENTRIES || saved.files.contains_key(name)
                    }) {
                        saved.files.insert(
                            name.to_string(),
                            ObservedFile {
                                stamp,
                                fingerprint: fingerprint.clone(),
                            },
                        );
                    }
                    fingerprint
                }
            };
            checked += 1;
            if checked == 1 || last_flush.elapsed() >= Duration::from_secs(3) {
                state.write(work_file, &saved, true)?;
                progress(checked, reused);
                last_flush = Instant::now();
            }
            Ok(fingerprint)
        },
    );
    let result = scan.and_then(|catalogue| {
        if let Some(baseline) = baseline {
            Ok(compare_catalogues(&baseline, &catalogue))
        } else {
            save_capture(state, &target, catalogue, stop)
        }
    });
    match result {
        Ok(mut report) => {
            if capture {
                discard_backup_checkpoint(state, work_file)?;
            } else {
                // Keep the verified stamps until the module durably records the final outcome.
                // Resuming still opens every file and checks that its stamp matches.
                state.write(work_file, &saved, true)?;
            }
            report["reused_files"] = json!(reused);
            Ok(report)
        }
        Err(error) => {
            state
                .write(work_file, &saved, true)
                .context("saving backup progress")?;
            Err(error)
        }
    }
}

pub fn discard_backup_checkpoint(state: &State, name: &str) -> Result<()> {
    match fs::remove_file(state.directory.join(name)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub const DEFAULT_LARGE_MIB: u64 = 1024;
pub const MAX_LARGE_MIB: u64 = 4096;
const MIB: u64 = 1024 * 1024;

pub fn backup_verification(mut report: Value) -> Value {
    report["verification"] = json!({
        "integrity": if report["state"] == "verified" { "confirmed" } else { "differences" },
        "sample_restore": "not_checked",
        "full_restore": "not_checked",
    });
    report
}

fn restore_one(
    state: &State,
    root: &Path,
    name: &str,
    expected: &Fingerprint,
    destination: &Path,
    budget: &mut Budget<'_>,
) -> Result<()> {
    budget.check()?;
    let source = resolve_relative(root, name)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    ensure!(
        &hash_file(&source, root, budget, Some(&mut output))? == expected,
        "restored SHA-256 differs from the reference: {name}"
    );
    output.sync_all()?;
    drop(output);
    ensure!(
        &hash_file(destination, &state.directory, budget, None)? == expected,
        "restored file differs from the reference: {name}"
    );
    Ok(())
}

pub fn restore_sample(state: &State, root: &Path, stop: &AtomicBool) -> Result<Value> {
    restore_with_options(state, root, stop, 0, |_, _| {})
}

pub fn restore_with_options(
    state: &State,
    root: &Path,
    stop: &AtomicBool,
    large_mib: u64,
    mut progress: impl FnMut(u64, u64),
) -> Result<Value> {
    let catalogue = load(state, root)?;
    let large_limit = large_mib.min(MAX_LARGE_MIB) * MIB;
    let large = catalogue
        .files
        .iter()
        .filter(|(_, file)| file.bytes > MAX_RESTORE_FILE && file.bytes <= large_limit)
        .max_by_key(|(_, file)| file.bytes);
    let candidates: Vec<_> = catalogue
        .files
        .iter()
        .filter(|(_, file)| file.bytes <= MAX_RESTORE_FILE)
        .collect();
    ensure!(
        !candidates.is_empty() || large.is_some(),
        "no catalogue files fit the sample size limit"
    );
    let rotation = format!("sample-{}", catalogue_name(root));
    let offset = state.read::<usize>(&rotation)?.unwrap_or(0) % candidates.len().max(1);
    let count = candidates.len().min(RESTORE_COUNT);
    let ordered = candidates
        .iter()
        .cycle()
        .skip(offset)
        .take(candidates.len())
        .copied();
    let mut sources = Vec::with_capacity(count);
    let mut extensions = std::collections::BTreeSet::new();
    let mut size_bands = std::collections::BTreeSet::new();
    for (name, file) in ordered.clone() {
        let extension = Path::new(name)
            .extension()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let size_band = usize::from(file.bytes >= 1024 * 1024);
        if !extensions.contains(&extension) || !size_bands.contains(&size_band) {
            extensions.insert(extension);
            size_bands.insert(size_band);
            sources.push((name, file));
        }
        if sources.len() == count {
            break;
        }
    }
    for (name, file) in ordered {
        if sources.len() == count {
            break;
        }
        if !sources.iter().any(|(selected, _)| *selected == name) {
            sources.push((name, file));
        }
    }
    if !sources.is_empty() {
        check_artifact_limit(state, "restored-", MAX_RESTORES)?;
    }
    let bytes_total = 2
        * (sources.iter().map(|(_, file)| file.bytes).sum::<u64>()
            + large.map_or(0, |(_, file)| file.bytes));
    let name = nonce();
    let staging = state.directory.join(format!(".restore-{name}"));
    let folder = state.directory.join(format!("restored-{name}"));
    fs::create_dir(&staging)?;
    let result = (|| {
        let mut update = |read| progress(read, bytes_total);
        let mut budget = if large_mib > 0 {
            Budget::background(stop)
        } else {
            Budget::new(stop)
        };
        budget.restore_file_limit = MAX_RESTORE_FILE.max(large_limit);
        budget.progress = Some(&mut update);
        let mut files = Vec::new();
        for (index, (name, expected)) in sources.into_iter().enumerate() {
            // Use inert output names even for executables in the backup.
            let restored_name = format!("sample-{}.bin", index + 1);
            restore_one(
                state,
                root,
                name,
                expected,
                &staging.join(&restored_name),
                &mut budget,
            )?;
            files.push(
                json!({"source": name, "restored": restored_name, "bytes": expected.bytes,
                "sha256": expected.sha256}),
            );
        }
        let large_sample = if let Some((name, fingerprint)) = large {
            let temporary = staging.join("large-test.bin");
            restore_one(state, root, name, fingerprint, &temporary, &mut budget)?;
            fs::remove_file(temporary)?;
            json!({"file": name, "bytes": fingerprint.bytes, "state": "verified"})
        } else if large_mib > 0 {
            json!({"state": "no_candidate", "limit_mib": large_mib})
        } else {
            Value::Null
        };
        budget.check()?;
        if files.is_empty() {
            fs::remove_dir(&staging)?;
        } else {
            fs::rename(&staging, &folder)?;
        }
        progress(bytes_total, bytes_total);
        // The published sample is useful even if saving the next position fails.
        let rotation_saved = state
            .write(&rotation, &((offset + 1) % candidates.len().max(1)), true)
            .is_ok();
        Ok(
            json!({"state": "restored", "destination": if files.is_empty() { None } else { Some(folder) },
            "files": files, "large_sample": large_sample,
            "sampled_files": count + usize::from(large.is_some()), "eligible_files": candidates.len() + usize::from(large.is_some()),
            "catalogue_files": catalogue.files.len(), "rotation_saved": rotation_saved,
            "verification": {
                "integrity": "not_checked", "sample_restore": "confirmed", "full_restore": "not_checked",
            }}),
        )
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        state: State,
        input: PathBuf,
        cleanup: Cleanup,
    }

    struct Cleanup(PathBuf);

    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl Fixture {
        fn new() -> Self {
            let directory = std::env::temp_dir().join(format!("avscan-maintenance-{}", nonce()));
            let input = directory.join("input");
            fs::create_dir_all(&input).unwrap();
            let state = State::open(&directory.join("profile")).unwrap();
            Self {
                state,
                input: input.canonicalize().unwrap(),
                cleanup: Cleanup(directory),
            }
        }

        fn write(&self, name: &str, value: &str) {
            fs::write(self.input.join(name), value).unwrap();
        }
    }

    #[test]
    fn backup_job_resumes_and_rechecks_files_whose_stamps_changed() {
        let fixture = Fixture::new();
        let stop = AtomicBool::new(false);
        fixture.write("a.txt", "first");
        fixture.write("b.txt", "second");
        let interrupted =
            backup_background(&fixture.state, &fixture.input, true, &stop, |checked, _| {
                assert_eq!(checked, 1);
                stop.store(true, Ordering::Relaxed);
            });
        assert!(interrupted.is_err());
        assert!(load(&fixture.state, &fixture.input).is_err());
        stop.store(false, Ordering::Relaxed);
        let done =
            backup_background(&fixture.state, &fixture.input, true, &stop, |_, _| {}).unwrap();
        assert_eq!(done["reused_files"], 1);
        assert_eq!(done["files"], 2);

        let interrupted =
            backup_background(&fixture.state, &fixture.input, false, &stop, |_, _| {
                stop.store(true, Ordering::Relaxed);
            });
        assert!(interrupted.is_err());
        let checkpoint: BackupCheckpoint =
            fixture.state.read("verify-progress.json").unwrap().unwrap();
        let processed = checkpoint.files.keys().next().unwrap();
        fixture.write(processed, "a different length");
        stop.store(false, Ordering::Relaxed);
        let done =
            backup_background(&fixture.state, &fixture.input, false, &stop, |_, _| {}).unwrap();
        assert_eq!(done["reused_files"], 0);
        assert_eq!(done["changed"], 1);
        assert!(fixture
            .state
            .read::<BackupCheckpoint>(VERIFY_CHECKPOINT)
            .unwrap()
            .is_some());
        discard_backup_checkpoint(&fixture.state, VERIFY_CHECKPOINT).unwrap();
        assert!(fixture
            .state
            .read::<BackupCheckpoint>("verify-progress.json")
            .unwrap()
            .is_none());
    }

    #[test]
    fn incremental_watch_rehashes_changed_files_and_runs_full_checks() {
        let fixture = Fixture::new();
        let stop = AtomicBool::new(false);
        fixture.write("a.txt", "first");
        fixture.write("b.txt", "second");
        capture(&fixture.state, &fixture.input, &stop).unwrap();
        let mut index = IntegrityWatch::default();

        let full = index
            .check(&fixture.state, &fixture.input, &stop, false)
            .unwrap();
        assert_eq!(full["hashed_files"], 2);
        let unchanged = index
            .check(&fixture.state, &fixture.input, &stop, false)
            .unwrap();
        assert_eq!(unchanged["hashed_files"], 0);
        fixture.write("a.txt", "different length");
        let changed = index
            .check(&fixture.state, &fixture.input, &stop, false)
            .unwrap();
        assert_eq!(changed["hashed_files"], 1);
        assert_eq!(changed["changed"], 1);
        let forced = index
            .check(&fixture.state, &fixture.input, &stop, true)
            .unwrap();
        assert_eq!(forced["hashed_files"], 2);
        for _ in 4..10 {
            let _ = index
                .check(&fixture.state, &fixture.input, &stop, false)
                .unwrap();
        }
        let periodic = index
            .check(&fixture.state, &fixture.input, &stop, false)
            .unwrap();
        assert_eq!(periodic["hashed_files"], 2);
    }

    #[test]
    fn restored_samples_rotate_and_reach_files_outside_the_first_three() {
        let fixture = Fixture::new();
        let stop = AtomicBool::new(false);
        for name in ["a.txt", "b.txt", "c.txt", "d.txt"] {
            fixture.write(name, "same contents");
        }
        capture(&fixture.state, &fixture.input, &stop).unwrap();
        fixture.write("d.txt", "bad contents");
        let first = restore_sample(&fixture.state, &fixture.input, &stop).unwrap();
        assert_eq!(first["sampled_files"], 3);
        assert_eq!(first["eligible_files"], 4);
        let next = restore_sample(&fixture.state, &fixture.input, &stop).unwrap_err();
        assert!(next.to_string().contains("d.txt"));
    }

    #[test]
    fn compares_large_catalogue_and_keeps_reference_immutable() {
        let fixture = Fixture::new();
        let stop = AtomicBool::new(false);
        for id in 0..10_000 {
            fixture.write(&format!("{id:05}.txt"), "one");
        }
        let first = capture(&fixture.state, &fixture.input, &stop).unwrap();
        assert_eq!(first["files"], 10_000);
        fixture.write("00000.txt", "two");
        fixture.write("new.txt", "new");
        fs::remove_file(fixture.input.join("00001.txt")).unwrap();
        assert!(capture(&fixture.state, &fixture.input, &stop).is_err());
        let report = compare(&fixture.state, &fixture.input, &stop).unwrap();
        assert_eq!(report["state"], "differences");
        assert_eq!(report["files"], 10_000);
        assert_eq!(report["differences"], 3);
        for key in ["added", "changed", "missing"] {
            assert_eq!(report[key], 1, "{key}");
        }
    }

    #[test]
    fn sample_is_published_only_after_its_content_matches() {
        let fixture = Fixture::new();
        let stop = AtomicBool::new(false);
        fixture.write("a.txt", "recover this");
        capture(&fixture.state, &fixture.input, &stop).unwrap();
        assert_eq!(
            compare(&fixture.state, &fixture.input, &stop).unwrap()["state"],
            "verified"
        );
        let report = restore_sample(&fixture.state, &fixture.input, &stop).unwrap();
        assert_eq!(report["state"], "restored");
        let restored = Path::new(report["destination"].as_str().unwrap()).join("sample-1.bin");
        assert_eq!(fs::read_to_string(restored).unwrap(), "recover this");
        fixture.write("a.txt", "bad contents");
        assert!(restore_sample(&fixture.state, &fixture.input, &stop).is_err());
        let mut published = 0;
        for entry in fs::read_dir(&fixture.state.directory).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.starts_with(".restore-"));
            published += usize::from(name.starts_with("restored-"));
        }
        assert_eq!(published, 1);
    }

    #[test]
    fn rejects_disallowed_root_and_canceled_capture() {
        let fixture = Fixture::new();
        let allowed = [fixture.input.clone()];
        let outside = fixture.cleanup.0.join("outside");
        fs::create_dir(&outside).unwrap();
        assert!(root(&outside, &allowed, &fixture.state).is_err());
        assert!(root(
            &fixture.cleanup.0,
            std::slice::from_ref(&fixture.cleanup.0),
            &fixture.state
        )
        .is_err());
        fixture.write("a.txt", "text");
        let stop = AtomicBool::new(true);
        assert!(capture(&fixture.state, &fixture.input, &stop).is_err());
        assert!(load(&fixture.state, &fixture.input).is_err());
    }
}
