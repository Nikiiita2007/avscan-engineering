use crate::api::Api;
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempPath;

const MAX_BYTES: u64 = 512 * 1024 * 1024;
const MODULE: &str = "net_analyzer";

pub struct Capture {
    path: TempPath,
    _name_file: Option<TempPath>,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct RecoveredCapture {
    pub id: String,
    pub name: String,
    pub bytes: u64,
}

fn inbox(profile: &Path) -> PathBuf {
    profile.join("modules").join(MODULE).join("inbox")
}

fn valid_id(id: &str) -> bool {
    id.strip_prefix("capture-")
        .and_then(|name| {
            name.strip_suffix(".pcap")
                .or_else(|| name.strip_suffix(".pcapng"))
        })
        .is_some_and(|stem| stem.len() == 12 && stem.bytes().all(|c| c.is_ascii_alphanumeric()))
}

fn ordinary(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 == 0
    }
    #[cfg(not(windows))]
    !meta.is_symlink()
}

fn safe_inbox(profile: &Path) -> Result<Option<PathBuf>, String> {
    let staging = inbox(profile);
    let meta = match fs::symlink_metadata(&staging) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    if !meta.is_dir() || !ordinary(&meta) {
        return Err("Папка временных копий недоступна.".into());
    }
    let root = profile.canonicalize().map_err(|error| error.to_string())?;
    let expected = inbox(&root);
    let staging = staging.canonicalize().map_err(|error| error.to_string())?;
    if staging != expected {
        return Err("Папка временных копий находится за пределами профиля.".into());
    }
    Ok(Some(staging))
}

fn regular_staged(path: &Path) -> Result<fs::Metadata, String> {
    let meta = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !meta.is_file() || !ordinary(&meta) {
        return Err("Временная копия должна быть обычным файлом.".into());
    }
    Ok(meta)
}

fn name_file(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".name");
    name.into()
}

fn label(path: &Path, fallback: &str) -> String {
    let metadata = name_file(path);
    let mut label = String::new();
    if regular_staged(&metadata).is_ok_and(|meta| meta.len() <= 4096)
        && File::open(metadata)
            .and_then(|file| file.take(4097).read_to_string(&mut label))
            .is_ok()
        && !label.is_empty()
        && label.len() <= 4096
        && !label.chars().any(char::is_control)
    {
        label
    } else {
        fallback.into()
    }
}

pub fn recoverable(profile: &Path) -> Result<Vec<RecoveredCapture>, String> {
    let Some(staging) = safe_inbox(profile)? else {
        return Ok(Vec::new());
    };
    let mut recovered = Vec::new();
    for entry in fs::read_dir(staging).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let Some(id) = entry
            .file_name()
            .to_str()
            .filter(|id| valid_id(id))
            .map(str::to_owned)
        else {
            continue;
        };
        let path = entry.path();
        if let Ok(meta) = regular_staged(&path) {
            recovered.push(RecoveredCapture {
                name: label(&path, &id),
                id,
                bytes: meta.len(),
            });
        }
    }
    recovered.sort_by(|first, second| first.name.cmp(&second.name).then(first.id.cmp(&second.id)));
    Ok(recovered)
}

fn recovered_path(profile: &Path, id: &str) -> Result<PathBuf, String> {
    if !valid_id(id) {
        return Err("Некорректное имя временной копии.".into());
    }
    let staging = safe_inbox(profile)?.ok_or("Папка временных копий недоступна.")?;
    let path = staging.join(id);
    regular_staged(&path)?;
    Ok(path)
}

pub fn adopt(profile: &Path, id: &str) -> Result<Capture, String> {
    let path = recovered_path(profile, id)?;
    let name = label(&path, id);
    let metadata = name_file(&path);
    let name_path = regular_staged(&metadata)
        .ok()
        .and_then(|_| TempPath::try_from_path(metadata).ok());
    Ok(Capture {
        path: TempPath::try_from_path(path).map_err(|error| error.to_string())?,
        _name_file: name_path,
        name,
    })
}

pub fn remove_recovered(profile: &Path, id: &str) -> Result<(), String> {
    let path = recovered_path(profile, id)?;
    fs::remove_file(&path).map_err(|error| error.to_string())?;
    let metadata = name_file(&path);
    if regular_staged(&metadata).is_ok() {
        let _ = fs::remove_file(metadata);
    }
    Ok(())
}

fn local_regular(path: &Path) -> bool {
    #[cfg(windows)]
    if path
        .as_os_str()
        .to_string_lossy()
        .to_ascii_uppercase()
        .starts_with(r"\\?\UNC\")
    {
        return false;
    }
    path.is_file()
}

pub fn stage(
    source: &Path,
    profile: &Path,
    cancel: &AtomicBool,
    progress: &impl Fn(Value),
) -> Result<Capture, String> {
    let suffix = match source.extension().and_then(|ext| ext.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("pcap") => ".pcap",
        Some(ext) if ext.eq_ignore_ascii_case("pcapng") => ".pcapng",
        _ => return Err("Выберите файл PCAP или PCAPNG.".into()),
    };
    let path = source.canonicalize().map_err(|error| error.to_string())?;
    if !local_regular(&path) {
        return Err("Выберите обычный локальный файл.".into());
    }
    let mut input = File::open(path).map_err(|error| error.to_string())?;
    let initial = input.metadata().map_err(|error| error.to_string())?;
    let total = initial.len();
    if total > MAX_BYTES {
        return Err("Размер файла превышает 512 МиБ.".into());
    }
    fs::create_dir_all(inbox(profile)).map_err(|error| error.to_string())?;
    let destination = safe_inbox(profile)?.ok_or("Папка временных копий недоступна.")?;
    let mut output = tempfile::Builder::new()
        .prefix("capture-")
        .suffix(suffix)
        .rand_bytes(12)
        .tempfile_in(destination)
        .map_err(|error| error.to_string())?;
    let mut read = 0u64;
    let mut buffer = vec![0; 128 * 1024];
    let mut last = Instant::now();
    progress(json!({"state": "copying", "progress": {"bytes_read": 0, "total_bytes": total}}));
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("Импорт отменён.".into());
        }
        let count = input.read(&mut buffer).map_err(|error| error.to_string())?;
        if count == 0 {
            break;
        }
        read += count as u64;
        if read > total {
            return Err("Файл изменился во время копирования.".into());
        }
        output
            .write_all(&buffer[..count])
            .map_err(|error| error.to_string())?;
        if last.elapsed() >= Duration::from_millis(100) {
            progress(
                json!({"state": "copying", "progress": {"bytes_read": read, "total_bytes": total}}),
            );
            last = Instant::now();
        }
    }
    let after = input.metadata().map_err(|error| error.to_string())?;
    if read != total || after.modified().ok() != initial.modified().ok() {
        return Err("Файл изменился во время копирования.".into());
    }
    output.flush().map_err(|error| error.to_string())?;
    let name = source
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let metadata = name_file(output.path());
    let name_path = if let Ok(mut sidecar) = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&metadata)
    {
        let guard = TempPath::try_from_path(metadata).ok();
        if sidecar.write_all(name.as_bytes()).is_ok() {
            guard
        } else {
            None
        }
    } else {
        None
    };
    Ok(Capture {
        path: output.into_temp_path(),
        _name_file: name_path,
        name,
    })
}

impl Capture {
    pub fn analyze(
        &self,
        api: &Api,
        repeat: bool,
        cancel: &AtomicBool,
        progress: &impl Fn(Value),
    ) -> Result<Value, String> {
        if cancel.load(Ordering::Relaxed) {
            return Err("Импорт отменён.".into());
        }
        let path: &Path = self.path.as_ref();
        let id = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("Некорректное имя временного файла.")?;
        let mut data = api
            .command(MODULE, "net.import", &json!({"id": id, "repeat": repeat}))?
            .ok_or("Анализатор не вернул статус операции.")?;
        let mut notified_cancel = false;
        while data["state"] == "running" {
            data["file_name"] = json!(self.name);
            progress(data);
            thread::sleep(Duration::from_millis(150));
            let action = if cancel.load(Ordering::Relaxed) && !notified_cancel {
                notified_cancel = true;
                "net.cancel"
            } else {
                "net.status"
            };
            data = api
                .command(MODULE, action, &json!({"id": id}))?
                .ok_or("Анализатор не вернул статус операции.")?;
        }
        data["file_name"] = json!(self.name);
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_a_copy_with_its_name_and_removes_only_the_selected_file() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("network sample.pcap");
        fs::write(&source, b"local fixture").unwrap();
        let capture = stage(&source, directory.path(), &AtomicBool::new(false), &|_| {}).unwrap();
        let retained = capture.path.keep().unwrap();
        let _retained_label = capture._name_file.unwrap().keep().unwrap();
        let adjacent = inbox(directory.path()).join("capture-notowned.pcap");
        fs::write(&adjacent, b"unrelated data").unwrap();
        let copies = recoverable(directory.path()).unwrap();
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].name, "network sample.pcap");
        assert!(remove_recovered(directory.path(), "../network sample.pcap").is_err());
        let recovered = adopt(directory.path(), &copies[0].id).unwrap();
        assert_eq!(recovered.name, "network sample.pcap");
        drop(recovered);
        assert!(!retained.exists());
        assert!(!name_file(&retained).exists());
        assert!(adjacent.exists());
        assert!(source.exists());
    }
}
