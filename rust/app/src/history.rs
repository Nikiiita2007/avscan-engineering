use crate::findings::ScanSnapshot;
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct HistoryEntry {
    pub id: String,
    pub started_at: String,
    pub command: String,
    pub all_roots: bool,
    pub path_count: u64,
    pub paths: Vec<String>,
    pub snapshot: ScanSnapshot,
    pub retry_count: u64,
    pub retry_available: bool,
    pub retry_paths_incomplete: bool,
}

impl HistoryEntry {
    fn from_value(value: &Value) -> Option<Self> {
        let text = |key| value.get(key)?.as_str().map(str::to_string);
        Some(Self {
            id: text("id")?,
            started_at: text("started_at")?,
            command: text("command")?,
            all_roots: value.get("scope")?.as_str()? == "all",
            path_count: value.get("path_count")?.as_u64()?,
            paths: value
                .get("paths")?
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            snapshot: ScanSnapshot::from_data(value)?,
            retry_count: value["retry_count"].as_u64().unwrap_or_default(),
            retry_available: value["retry_available"].as_bool().unwrap_or_default(),
            retry_paths_incomplete: value["retry_paths_incomplete"].as_bool().unwrap_or(false),
        })
    }
}

pub struct HistoryPage {
    pub limit: u64,
    pub warning: bool,
    pub scans: Vec<HistoryEntry>,
}

impl HistoryPage {
    pub fn from_value(value: &Value) -> Result<Self, String> {
        if value.get("version").and_then(Value::as_u64) != Some(1) {
            return Err("Неизвестный формат истории.".to_string());
        }
        let list = value
            .get("scans")
            .and_then(Value::as_array)
            .ok_or_else(|| "В ответе отсутствует список проверок.".to_string())?;
        let scans: Vec<_> = list.iter().filter_map(HistoryEntry::from_value).collect();
        Ok(Self {
            limit: value.get("limit").and_then(Value::as_u64).unwrap_or(200),
            warning: value
                .get("warning")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || scans.len() != list.len(),
            scans,
        })
    }
}

/// Exports the whole page to a new file in the local profile.
pub fn export(data_dir: &Path, value: &Value) -> io::Result<PathBuf> {
    let bytes = serde_json::to_vec_pretty(value)?;
    let directory = data_dir.join("exports");
    fs::create_dir_all(&directory)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let target = directory.join(format!(
        "avscan-history-{}-{}.json",
        now.as_nanos(),
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&target)?;
    let result = file
        .write_all(&bytes)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(&target);
        return Err(error);
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn export_creates_a_new_json_file_for_each_request() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("avscan-export-{}-{stamp}", std::process::id()));
        let value = json!({"version": 1, "scans": [], "warning": false});
        let first = export(&root, &value).unwrap();
        let second = export(&root, &value).unwrap();
        assert_ne!(first, second);
        assert_eq!(first.parent().unwrap(), root.join("exports"));
        let decoded: Value = serde_json::from_slice(&fs::read(first).unwrap()).unwrap();
        assert_eq!(decoded, value);
        fs::remove_dir_all(root).unwrap();
    }
}
