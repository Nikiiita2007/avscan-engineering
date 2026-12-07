use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_DISK_JSON: u64 = 20 * 1024 * 1024;
static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

pub fn nonce() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seq = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
    format!("{}-{}-{seq}", now.as_nanos(), std::process::id())
}

pub fn is_link(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

pub struct State {
    pub directory: PathBuf,
    _lock: File,
}

impl State {
    pub fn open(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            bail!("state_dir must be an absolute path");
        }
        fs::create_dir_all(path).context("creating module state directory")?;
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir() || is_link(&meta) {
            bail!("module state must be an ordinary directory");
        }
        let directory = fs::canonicalize(path)?;
        let lock_path = directory.join("owner.lock");
        if fs::symlink_metadata(&lock_path).is_ok_and(|meta| is_link(&meta) || !meta.is_file()) {
            bail!("invalid state lock");
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        lock.try_lock().context("module state is already in use")?;
        Ok(Self {
            directory,
            _lock: lock,
        })
    }

    pub fn read<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        let path = self.directory.join(name);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if !meta.is_file() || is_link(&meta) || meta.len() >= MAX_DISK_JSON {
            bail!("invalid state file: {name}");
        }
        let reader = BufReader::new(File::open(path)?.take(MAX_DISK_JSON));
        Ok(Some(
            serde_json::from_reader(reader).with_context(|| format!("reading {name}"))?,
        ))
    }

    /// The module owns a profile lock. A completed file is exposed only after flushing it.
    pub fn write(&self, name: &str, value: &impl Serialize, replace: bool) -> Result<()> {
        let target = self.directory.join(name);
        match fs::symlink_metadata(&target) {
            Ok(meta) if replace && meta.is_file() && !is_link(&meta) => {}
            Ok(_) => bail!("state file already exists or is invalid: {name}"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let temp = self.directory.join(format!(".{}.tmp", nonce()));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        let result = (|| {
            let mut writer = BufWriter::new(file);
            serde_json::to_writer(&mut writer, value)?;
            writer.write_all(b"\n")?;
            writer.flush()?;
            writer.get_ref().sync_all()?;
            drop(writer);
            if fs::metadata(&temp)?.len() >= MAX_DISK_JSON {
                bail!("module state exceeds its size limit");
            }
            fs::rename(&temp, target)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
}
