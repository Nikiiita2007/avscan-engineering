use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::prelude::{Engine, BASE64_STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

const FORMAT: &str = "avscan-windows-log-v1";
const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_ROWS: usize = 500;

#[derive(Deserialize, Serialize)]
struct Summary {
    channel: String,
    rule: String,
    severity: String,
    count: u64,
}

impl Summary {
    fn from_finding(finding: &Value) -> Result<Self, String> {
        let channel = finding["channel"].as_str().unwrap_or_default();
        let rule = finding["rule"].as_str().unwrap_or_default();
        let severity = finding["severity"].as_str().unwrap_or_default();
        if !matches!(
            (channel, rule, severity),
            ("System", "windows.service_installations", "low")
                | ("Security", "windows.logon_failures", "medium")
        ) {
            return Err("В отчёт можно экспортировать только найденные события Windows.".into());
        }
        let count = finding["count"]
            .as_u64()
            .ok_or("Некорректное число событий.")?;
        Ok(Self {
            channel: channel.into(),
            rule: rule.into(),
            severity: severity.into(),
            count,
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: String,
    summary: Vec<Summary>,
    nonce: String,
    encrypted_findings: String,
}

fn associated_data(summary: &[Summary]) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&(FORMAT, summary)).map_err(|error| error.to_string())
}

fn create_file(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| format!("{} · {error}", path.display()))
}

fn flush(mut file: File, data: &[u8]) -> io::Result<()> {
    file.write_all(data)?;
    file.sync_all()
}

pub fn write(report: &Path, key_file: &Path, findings: &[Value]) -> Result<(), String> {
    if report == key_file {
        return Err("Укажите разные пути для отчёта и ключа.".into());
    }
    if findings.is_empty() || findings.len() > MAX_ROWS {
        return Err("Нет находок Windows для экспорта или превышен лимит отчёта.".into());
    }
    let summary = findings
        .iter()
        .map(Summary::from_finding)
        .collect::<Result<Vec<_>, _>>()?;
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut key[..])
        .and_then(|_| getrandom::fill(&mut nonce))
        .map_err(|error| error.to_string())?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|error| error.to_string())?;
    let plaintext =
        Zeroizing::new(serde_json::to_vec(findings).map_err(|error| error.to_string())?);
    if plaintext.len() > MAX_BYTES / 2 {
        return Err("Находки не помещаются в отчёт.".into());
    }
    let aad = associated_data(&summary)?;
    let encrypted = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "Не удалось зашифровать отчёт.".to_string())?;
    let envelope = Envelope {
        format: FORMAT.into(),
        summary,
        nonce: BASE64_STANDARD.encode(nonce),
        encrypted_findings: BASE64_STANDARD.encode(encrypted),
    };
    let bytes = serde_json::to_vec_pretty(&envelope).map_err(|error| error.to_string())?;
    if bytes.len() > MAX_BYTES {
        return Err("Отчёт превышает предел размера.".into());
    }
    let key_handle = create_file(key_file)?;
    if let Err(error) = flush(key_handle, &key[..]) {
        let _ = fs::remove_file(key_file);
        return Err(error.to_string());
    }
    let result = create_file(report).and_then(|target| {
        flush(target, &bytes).map_err(|error| {
            let _ = fs::remove_file(report);
            error.to_string()
        })
    });
    if result.is_err() {
        let _ = fs::remove_file(key_file);
    }
    result
}

fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|error| format!("{} · {error}", path.display()))?;
    if !file
        .metadata()
        .is_ok_and(|meta| meta.is_file() && meta.len() <= limit as u64)
    {
        return Err("Проверьте тип и размер файла.".into());
    }
    let mut data = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|error| error.to_string())?;
    if data.len() > limit {
        return Err("Файл превысил допустимый размер.".into());
    }
    Ok(data)
}

pub fn decrypt(report: &Path, key_file: &Path) -> Result<Value, String> {
    let envelope: Envelope = serde_json::from_slice(&read_limited(report, MAX_BYTES)?)
        .map_err(|error| error.to_string())?;
    if envelope.format != FORMAT || envelope.summary.len() > MAX_ROWS {
        return Err("Неизвестный формат или размер отчёта AVScan.".into());
    }
    let key = Zeroizing::new(read_limited(key_file, 32)?);
    let cipher =
        Aes256Gcm::new_from_slice(&key[..]).map_err(|_| "Некорректный файл ключа.".to_string())?;
    let nonce = BASE64_STANDARD
        .decode(envelope.nonce)
        .map_err(|error| error.to_string())?;
    if nonce.len() != 12 {
        return Err("Некорректный отчёт AVScan.".into());
    }
    let aad = associated_data(&envelope.summary)?;
    let data = BASE64_STANDARD
        .decode(envelope.encrypted_findings)
        .map_err(|error| error.to_string())?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &data,
                    aad: &aad,
                },
            )
            .map_err(|_| "Ключ не подходит или отчёт был изменён.".to_string())?,
    );
    let findings: Vec<Value> =
        serde_json::from_slice(&plaintext).map_err(|error| error.to_string())?;
    Ok(json!({"format": FORMAT, "findings": findings}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correct_key_restores_fields_and_tampering_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let report = dir.path().join("report.json");
        let key = dir.path().join("report.key");
        let input = json!({
            "finding_id": "123-1-3",
            "channel": "System", "rule": "windows.service_installations",
            "severity": "low", "count": 2, "message": "Hidden private user"
        });
        write(&report, &key, std::slice::from_ref(&input)).unwrap();
        let raw = fs::read_to_string(&report).unwrap();
        assert!(!raw.contains("Hidden private user") && !raw.contains("123-1-3"));
        assert_eq!(decrypt(&report, &key).unwrap()["findings"][0], input);
        let wrong = dir.path().join("wrong.key");
        fs::write(&wrong, [0; 32]).unwrap();
        assert!(decrypt(&report, &wrong).is_err());
        let mut modified: Value = serde_json::from_str(&raw).unwrap();
        modified["summary"][0]["count"] = json!(999);
        fs::write(&report, modified.to_string()).unwrap();
        assert!(decrypt(&report, &key).is_err());
    }
}
