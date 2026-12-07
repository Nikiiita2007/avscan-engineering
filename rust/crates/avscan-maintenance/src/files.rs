use crate::state::{is_link, nonce, State};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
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

#[derive(Debug, Deserialize, Serialize)]
pub struct Catalogue {
    version: u8,
    root: String,
    files: BTreeMap<String, Fingerprint>,
    skipped_links: usize,
}

pub struct Budget<'a> {
    stop: &'a AtomicBool,
    deadline: Instant,
    remaining_bytes: u64,
    visited: usize,
    names: usize,
}

impl<'a> Budget<'a> {
    pub fn new(stop: &'a AtomicBool) -> Self {
        Self {
            stop,
            deadline: Instant::now() + Duration::from_secs(22),
            remaining_bytes: MAX_BYTES,
            visited: 0,
            names: 0,
        }
    }

    pub fn check(&self) -> Result<()> {
        ensure!(!self.stop.load(Ordering::Relaxed), "operation canceled");
        ensure!(Instant::now() < self.deadline, "operation deadline reached");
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

fn hash_file(
    path: &Path,
    root: &Path,
    budget: &mut Budget<'_>,
    mut copy: Option<&mut File>,
) -> Result<Fingerprint> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && !is_link(&meta),
        "selected input is not a regular file"
    );
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let before = file.metadata()?;
    ensure!(before.is_file() && !is_link(&before), "file type changed");
    verify_opened_path(&file, path, root)?;
    if copy.is_some() && before.len() > MAX_RESTORE_FILE {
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

#[cfg(not(windows))]
fn verify_opened_path(_: &File, path: &Path, root: &Path) -> Result<()> {
    ensure!(
        fs::canonicalize(path)?.starts_with(root),
        "file moved outside the selected root"
    );
    Ok(())
}

pub fn snapshot(root: &Path, stop: &AtomicBool) -> Result<Catalogue> {
    let mut budget = Budget::new(stop);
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
        ensure!(
            fs::canonicalize(&path)?.starts_with(root),
            "entry moved outside the selected root"
        );
        if metadata.is_dir() {
            ensure!(
                directories.len() < MAX_DEPTH,
                "directory depth limit reached"
            );
            directories.push(fs::read_dir(path)?);
        } else {
            let fingerprint = hash_file(&path, root, &mut budget, None)?;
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
    let catalogue = snapshot(root, stop)?;
    ensure!(
        !catalogue.files.is_empty(),
        "the directory has no regular files"
    );
    ensure!(!stop.load(Ordering::Relaxed), "operation canceled");
    state.write(&name, &catalogue, false)?;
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
    let baseline = load(state, root)?;
    let current = snapshot(root, stop)?;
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
    Ok(json!({
        "state": if differences == 0 { "verified" } else { "differences" },
        "root": current.root, "files": current.files.len(), "skipped_links": current.skipped_links,
        "added": changes.added, "changed": changes.changed, "missing": changes.missing,
        "differences": differences, "changes": changes.samples,
        "change_fingerprint": format!("{:x}", changes.fingerprint.finalize()),
    }))
}

pub fn restore_sample(state: &State, root: &Path, stop: &AtomicBool) -> Result<Value> {
    let catalogue = load(state, root)?;
    let sources: Vec<_> = catalogue
        .files
        .iter()
        .filter(|(_, file)| file.bytes <= MAX_RESTORE_FILE)
        .take(RESTORE_COUNT)
        .collect();
    ensure!(
        !sources.is_empty(),
        "no catalogue files fit the sample size limit"
    );
    check_artifact_limit(state, "restored-", MAX_RESTORES)?;
    let name = nonce();
    let staging = state.directory.join(format!(".restore-{name}"));
    let folder = state.directory.join(format!("restored-{name}"));
    fs::create_dir(&staging)?;
    let result = (|| {
        let mut budget = Budget::new(stop);
        let mut files = Vec::new();
        for (index, (name, expected)) in sources.into_iter().enumerate() {
            budget.check()?;
            let source = resolve_relative(root, name)?;
            // Isolated outputs use inert, fixed names even when the input contains an executable.
            let restored_name = format!("sample-{}.bin", index + 1);
            let destination = staging.join(&restored_name);
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&destination)?;
            let fingerprint = hash_file(&source, root, &mut budget, Some(&mut output))?;
            ensure!(
                &fingerprint == expected,
                "restored SHA-256 differs from the reference: {name}"
            );
            output.sync_all()?;
            drop(output);
            ensure!(
                &hash_file(&destination, &state.directory, &mut budget, None)? == expected,
                "restored file differs from the reference: {name}"
            );
            files.push(
                json!({"source": name, "restored": restored_name, "bytes": fingerprint.bytes,
                "sha256": fingerprint.sha256}),
            );
        }
        budget.check()?;
        fs::rename(&staging, &folder)?;
        Ok(json!({"state": "restored", "destination": folder, "files": files}))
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
