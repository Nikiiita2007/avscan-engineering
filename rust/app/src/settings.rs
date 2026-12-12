use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const FILE_NAME: &str = "desktop-settings.json";
const MAX_BYTES: u64 = 128 * 1024;

#[derive(Clone, Debug)]
pub struct Settings {
    pub osv_directory: Option<PathBuf>,
    pub backup_large_mib: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            osv_directory: None,
            backup_large_mib: 1024,
        }
    }
}

impl Settings {
    pub fn load(directory: &Path) -> io::Result<Self> {
        let path = directory.join(FILE_NAME);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error),
        };
        if !meta.file_type().is_file() || meta.len() >= MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Недопустимый файл настроек",
            ));
        }
        let value: Value = serde_json::from_reader(File::open(path)?.take(MAX_BYTES))?;
        Ok(Self {
            osv_directory: value["osv_directory"]
                .as_str()
                .map(PathBuf::from)
                .filter(|path| path.is_absolute()),
            backup_large_mib: value["backup_large_mib"]
                .as_u64()
                .unwrap_or(1024)
                .clamp(8, 4096),
        })
    }

    pub fn save(&self, directory: &Path) -> io::Result<()> {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temp = directory.join(format!(
            ".desktop-settings-{}-{time}.tmp",
            std::process::id()
        ));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp)?;
        let value = json!({
            "osv_directory": self.osv_directory,
            "backup_large_mib": self.backup_large_mib,
        });
        let result = (|| {
            serde_json::to_writer(&mut file, &value)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp, directory.join(FILE_NAME))
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chosen_osv_folder_and_restore_limit_are_persistent() {
        let path = std::env::temp_dir().join(format!(
            "avscan-settings-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        fs::create_dir(&path).unwrap();
        let initial = Settings::load(&path).unwrap();
        assert_eq!(initial.backup_large_mib, 1024);
        let mut settings = Settings {
            osv_directory: Some(path.join("offline archive")),
            backup_large_mib: 2048,
        };
        settings.save(&path).unwrap();
        let loaded = Settings::load(&path).unwrap();
        assert_eq!(loaded.osv_directory, settings.osv_directory);
        assert_eq!(loaded.backup_large_mib, 2048);
        settings.osv_directory = None;
        settings.save(&path).unwrap();
        assert!(Settings::load(&path).unwrap().osv_directory.is_none());
        fs::remove_dir_all(&path).unwrap();
    }
}
