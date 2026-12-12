use std::fs::{self, File};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

pub struct Import {
    pub id: String,
    pub cancel: AtomicBool,
    status: Mutex<Value>,
}

impl Import {
    pub fn new(id: &str) -> Arc<Self> {
        Arc::new(Self {
            id: id.into(),
            cancel: AtomicBool::new(false),
            status: Mutex::new(json!({"state": "running", "id": id})),
        })
    }

    pub fn value(&self) -> Value {
        self.status.lock().expect("import status lock").clone()
    }

    pub fn set(&self, value: Value) {
        *self.status.lock().expect("import status lock") = value;
    }

    pub fn stop(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

pub fn open_staged(root: &Path, id: &str) -> Result<File, String> {
    let stem = id.strip_prefix("capture-").and_then(|name| {
        name.strip_suffix(".pcap")
            .or_else(|| name.strip_suffix(".pcapng"))
    });
    if !stem.is_some_and(|stem| {
        (6..=64).contains(&stem.len()) && stem.bytes().all(|c| c.is_ascii_alphanumeric())
    }) {
        return Err("invalid staged capture name".into());
    }
    let root_meta = fs::symlink_metadata(root).map_err(|error| error.to_string())?;
    if !root_meta.is_dir() || is_link(&root_meta) {
        return Err("capture staging must be a regular local directory".into());
    }
    let staged = root.join(id);
    let meta = fs::symlink_metadata(&staged).map_err(|error| error.to_string())?;
    if !meta.is_file() || is_link(&meta) {
        return Err("staged capture must be a regular local file".into());
    }
    let real_root = fs::canonicalize(root).map_err(|error| error.to_string())?;
    let real_path = fs::canonicalize(&staged).map_err(|error| error.to_string())?;
    if real_path.parent() != Some(real_root.as_path()) {
        return Err("capture is outside staging".into());
    }
    #[cfg(windows)]
    if real_path
        .as_os_str()
        .to_string_lossy()
        .starts_with(r"\\?\UNC\")
    {
        return Err("capture staging must be local".into());
    }
    File::open(real_path).map_err(|error| error.to_string())
}

fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    meta.is_symlink()
}
