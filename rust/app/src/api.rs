//! Calls of the orchestrator HTTP API (loopback only, bearer token).

use crate::events::{self, BusEvent};
use crate::text;

use serde_json::{json, Value};
use std::time::Duration;
use ureq::Agent;

/// One module as `GET /modules` reports it.
#[derive(Debug, Clone, PartialEq)]
pub struct ModuleRow {
    pub id: String,
    pub state: String,
    pub error: Option<String>,
    pub commands: Vec<String>,
    pub scan_roots: Option<Vec<String>>,
}

#[derive(Clone)]
pub struct Api {
    agent: Agent,
    slow: Agent,
    base: String,
    auth: String,
}

fn agent_with(seconds: u64) -> Agent {
    let config = Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(seconds)))
        .build();
    config.into()
}

/// What the user should read for a status code the API can answer with.
pub fn status_text(code: u16) -> String {
    match code {
        401 => text::HTTP_401.to_string(),
        403 => text::HTTP_403.to_string(),
        404 => text::HTTP_404.to_string(),
        409 => text::HTTP_409.to_string(),
        429 => text::HTTP_429.to_string(),
        502 => text::HTTP_502.to_string(),
        504 => text::HTTP_504.to_string(),
        other => format!("{}: {other}.", text::HTTP_OTHER),
    }
}

fn describe(error: ureq::Error) -> String {
    match error {
        ureq::Error::StatusCode(code) => status_text(code),
        other => other.to_string(),
    }
}

/// Returns optional result details on success or the module's error on refusal.
pub fn parse_outcome(value: &Value) -> Result<Option<Value>, String> {
    if value.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        return Ok(value.get("data").filter(|data| data.is_object()).cloned());
    }
    let reason = value.get("error").and_then(Value::as_str);
    Err(reason.unwrap_or(text::REFUSED).to_string())
}

impl Api {
    pub fn new(port: u16, token: &str) -> Self {
        Self {
            agent: agent_with(5),
            slow: agent_with(35),
            base: format!("http://127.0.0.1:{port}"),
            auth: format!("Bearer {token}"),
        }
    }

    pub fn base(&self) -> &str {
        self.base.as_str()
    }

    pub fn auth(&self) -> &str {
        self.auth.as_str()
    }

    fn fetch(&self, path: &str) -> Result<Value, String> {
        let url = format!("{}{}", self.base, path);
        let request = self.agent.get(url.as_str());
        let request = request.header("Authorization", self.auth.as_str());
        let mut response = request.call().map_err(describe)?;
        let body = response.body_mut();
        body.read_json().map_err(describe)
    }

    pub fn modules(&self) -> Result<Vec<ModuleRow>, String> {
        let value = self.fetch("/modules")?;
        Ok(parse_modules(&value))
    }

    /// The last events of the bus (the orchestrator keeps up to 500), oldest first.
    pub fn recent(&self, limit: u32) -> Result<Vec<BusEvent>, String> {
        let path = format!("/events/recent?limit={limit}");
        let value = self.fetch(path.as_str())?;
        Ok(parse_events(&value))
    }

    pub fn scan_history(&self) -> Result<Value, String> {
        self.fetch("/scans/history")
    }

    /// `start` or `stop` for one module (`POST /modules/{id}/{action}`).
    pub fn module_action(&self, id: &str, action: &str) -> Result<(), String> {
        let url = format!("{}/modules/{id}/{action}", self.base);
        let request = self.agent.post(url.as_str());
        let request = request.header("Authorization", self.auth.as_str());
        request.send_empty().map(drop).map_err(describe)
    }

    /// Sends a command and waits for the answer of the module (the server waits up to 30 s).
    pub fn command(&self, module: &str, name: &str, args: &Value) -> Result<Option<Value>, String> {
        let url = format!("{}/modules/{module}/command", self.base);
        let request = self.slow.post(url.as_str());
        let request = request.header("Authorization", self.auth.as_str());
        let body = json!({ "name": name, "args": args });
        let mut response = request.send_json(&body).map_err(describe)?;
        let value: Value = response.body_mut().read_json().map_err(describe)?;
        parse_outcome(&value)
    }
}

fn parse_module(item: &Value) -> Option<ModuleRow> {
    let id = item.get("id")?.as_str()?.to_string();
    let state = item
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let error = item.get("error").and_then(Value::as_str);
    let mut commands = Vec::new();
    if let Some(list) = item.get("capabilities").and_then(Value::as_array) {
        for name in list.iter().filter_map(Value::as_str) {
            commands.push(name.to_string());
        }
    }
    Some(ModuleRow {
        id,
        state: state.to_string(),
        error: error.map(str::to_string),
        commands,
        scan_roots: item
            .get("scan_roots")
            .and_then(Value::as_array)
            .map(|paths| {
                paths
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            }),
    })
}

/// Reads the answer of `GET /modules`. Items without an id are skipped.
pub fn parse_modules(value: &Value) -> Vec<ModuleRow> {
    match value.as_array() {
        Some(items) => items.iter().filter_map(parse_module).collect(),
        None => Vec::new(),
    }
}

/// Reads the answer of `GET /events/recent`.
pub fn parse_events(value: &Value) -> Vec<BusEvent> {
    match value.as_array() {
        Some(items) => items.iter().filter_map(events::bus_event).collect(),
        None => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modules_are_parsed() {
        let value = json!([
            {
                "id": "log_hunter",
                "state": "running",
                "error": null,
                "capabilities": ["log.hunt"]
            },
            {
                "id": "antivirus",
                "state": "failed",
                "error": "no database",
                "capabilities": ["scan.file", "scan.full"]
            },
            { "state": "running" }
        ]);
        let rows = parse_modules(&value);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].id, "log_hunter");
        assert_eq!(rows[0].state, "running");
        assert_eq!(rows[0].error, None);
        assert_eq!(rows[1].error.as_deref(), Some("no database"));
        assert_eq!(rows[1].commands, ["scan.file", "scan.full"]);
    }

    #[test]
    fn a_missing_state_is_unknown() {
        let rows = parse_modules(&json!([{ "id": "x_module" }]));
        assert_eq!(rows[0].state, "unknown");
        assert!(rows[0].commands.is_empty());
    }

    #[test]
    fn an_answer_that_is_not_a_list_gives_no_modules() {
        assert!(parse_modules(&json!({})).is_empty());
        assert!(parse_events(&json!({})).is_empty());
    }

    #[test]
    fn events_are_parsed_and_broken_ones_skipped() {
        let value = json!([
            { "topic": "a.b", "source": "a", "data": { "severity": "low" } },
            { "source": "no topic" }
        ]);
        let list = parse_events(&value);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].topic, "a.b");
        assert_eq!(list[0].data["severity"], "low");
    }

    #[test]
    fn a_command_answer_is_a_success_or_the_error_text() {
        assert_eq!(parse_outcome(&json!({ "ok": true })), Ok(None));
        let data = json!({ "state": "finished", "partial": true, "errors": 1 });
        assert_eq!(
            parse_outcome(&json!({ "ok": true, "data": data })),
            Ok(Some(data))
        );
        let failed = parse_outcome(&json!({ "ok": false, "error": "too many scans" }));
        assert_eq!(failed, Err("too many scans".to_string()));
        assert!(parse_outcome(&json!({})).is_err());
    }

    #[test]
    fn known_status_codes_have_texts() {
        assert!(status_text(429).contains("429"));
        assert!(status_text(504).contains("504"));
        assert!(status_text(500).contains("500"));
        assert_ne!(status_text(401), status_text(403));
    }
}
