//! Package-to-record lookup for immutable local OSV ZIP exports.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use crate::osv::{self, Ecosystem};

const MAX_ARCHIVE: u64 = 512 * 1024 * 1024;
const MAX_ADVISORY: u64 = 1024 * 1024;
const MAX_EXPANDED: u64 = 8 * 1024 * 1024 * 1024;
const MAX_ADVISORIES: usize = 1_000_000;
const MAX_INDEX: u64 = 128 * 1024 * 1024;

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Stamp {
    path: PathBuf,
    len: u64,
    modified_ns: u128,
}

impl Stamp {
    fn new(path: &Path, meta: &Metadata) -> io::Result<Self> {
        let modified_ns = meta
            .modified()?
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        Ok(Self {
            path: fs::canonicalize(path)?,
            len: meta.len(),
            modified_ns,
        })
    }
}

#[derive(Deserialize, Serialize)]
pub struct Index {
    version: u8,
    stamp: Stamp,
    pub packages: BTreeMap<String, Vec<usize>>,
    pub newest: Option<String>,
    pub complete: bool,
}

impl Index {
    pub fn load(
        directory: &Path,
        kind: Ecosystem,
        archive: &Path,
        meta: &Metadata,
    ) -> io::Result<Option<Self>> {
        let path = index_path(directory, kind);
        let index_meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !index_meta.is_file()
            || index_meta.file_type().is_symlink()
            || index_meta.len() >= MAX_INDEX
        {
            return Err(io::Error::other("invalid local OSV index"));
        }
        let index: Self =
            serde_json::from_reader(BufReader::new(File::open(path)?.take(MAX_INDEX)))?;
        Ok((index.version == 1 && index.stamp == Stamp::new(archive, meta)?).then_some(index))
    }
}

fn index_path(directory: &Path, kind: Ecosystem) -> PathBuf {
    directory.join(format!("osv-{}.json", kind.name()))
}

#[derive(Deserialize)]
struct Entry {
    modified: Option<String>,
    withdrawn: Option<String>,
    #[serde(default)]
    affected: Vec<Affected>,
}

#[derive(Deserialize)]
struct Affected {
    package: Option<Package>,
}

#[derive(Deserialize)]
struct Package {
    ecosystem: String,
    name: String,
}

pub fn prepare(
    directory: &Path,
    cache: &Path,
    canceled: &AtomicBool,
    mut progress: impl FnMut(&str, usize, usize),
) -> io::Result<usize> {
    fs::create_dir_all(directory)?;
    if !fs::symlink_metadata(directory)?.file_type().is_dir() {
        return Err(io::Error::other("invalid OSV index directory"));
    }
    let mut prepared = 0;
    for kind in [Ecosystem::Cargo, Ecosystem::Npm] {
        let Some(archive) = osv::database_path(cache, kind) else {
            continue;
        };
        let meta = fs::metadata(&archive)?;
        if Index::load(directory, kind, &archive, &meta)
            .ok()
            .flatten()
            .is_none()
        {
            build(directory, kind, &archive, &meta, canceled, &mut progress)?;
        }
        prepared += 1;
    }
    if prepared == 0 {
        return Err(io::Error::other("no OSV archives for Cargo or npm"));
    }
    Ok(prepared)
}

fn build(
    directory: &Path,
    kind: Ecosystem,
    path: &Path,
    meta: &Metadata,
    canceled: &AtomicBool,
    progress: &mut impl FnMut(&str, usize, usize),
) -> io::Result<()> {
    if !meta.is_file() || meta.len() > MAX_ARCHIVE {
        return Err(io::Error::other("OSV archive exceeds its size limit"));
    }
    let stamp = Stamp::new(path, meta)?;
    let mut archive = zip::ZipArchive::new(BufReader::new(File::open(path)?))?;
    if archive.len() > MAX_ADVISORIES {
        return Err(io::Error::other("OSV archive has too many entries"));
    }
    let total = archive.len();
    let mut index = Index {
        version: 1,
        stamp,
        packages: BTreeMap::new(),
        newest: None,
        complete: true,
    };
    let mut expanded = 0;
    let mut next = Instant::now();
    for position in 0..total {
        if canceled.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "OSV index preparation stopped",
            ));
        }
        let now = Instant::now();
        if now >= next {
            progress(kind.name(), position, total);
            next = now + Duration::from_secs(1);
        }
        let entry = archive.by_index(position)?;
        if entry.is_dir() || !entry.name().ends_with(".json") {
            continue;
        }
        if entry.size() > MAX_ADVISORY || expanded >= MAX_EXPANDED {
            return Err(io::Error::other("OSV archive exceeds its expansion limit"));
        }
        let mut bytes = Vec::new();
        entry
            .take((MAX_ADVISORY + 1).min(MAX_EXPANDED - expanded + 1))
            .read_to_end(&mut bytes)?;
        expanded += bytes.len() as u64;
        if bytes.len() as u64 > MAX_ADVISORY || expanded > MAX_EXPANDED {
            return Err(io::Error::other("OSV archive exceeds its expansion limit"));
        }
        let Ok(entry) = serde_json::from_slice::<Entry>(&bytes) else {
            index.complete = false;
            continue;
        };
        if let Some(date) = entry
            .modified
            .filter(|date| date.is_ascii() && (20..=40).contains(&date.len()))
        {
            if index.newest.as_ref().is_none_or(|old| &date > old) {
                index.newest = Some(date);
            }
        }
        if entry.withdrawn.is_none() {
            for package in entry
                .affected
                .into_iter()
                .filter_map(|affected| affected.package)
            {
                if package.ecosystem == kind.name()
                    && !package.name.is_empty()
                    && package.name.len() <= 256
                {
                    let positions = index.packages.entry(package.name).or_default();
                    if positions.last() != Some(&position) {
                        positions.push(position);
                    }
                }
            }
        }
    }
    if index.stamp != Stamp::new(path, &fs::metadata(path)?)? {
        return Err(io::Error::other(
            "OSV archive changed during index preparation",
        ));
    }
    if index.packages.is_empty() {
        return Err(io::Error::other("no package advisories in the OSV archive"));
    }
    progress(kind.name(), total, total);
    let target = index_path(directory, kind);
    let temp_id = Instant::now();
    let temp = directory.join(
        format!(".osv-{}-{temp_id:?}.tmp", std::process::id()).replace(['{', '}', ':', ' '], "_"),
    );
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temp)?;
    let result = (|| {
        let mut writer = BufWriter::new(file);
        serde_json::to_writer(&mut writer, &index)?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
        drop(writer);
        if fs::metadata(&temp)?.len() >= MAX_INDEX {
            return Err(io::Error::other("OSV index exceeds its size limit"));
        }
        fs::rename(&temp, target)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}
