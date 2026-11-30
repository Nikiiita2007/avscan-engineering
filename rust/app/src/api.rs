//! Calls of the orchestrator HTTP API (loopback only, bearer token).

use serde_json::Value;
use std::time::Duration;
use ureq::Agent;

/// One module as `GET /modules` reports it.
#[derive(Debug, Clone, PartialEq)]
pub struct ModuleRow {
    pub id: String,
    pub state: String,
    pub error: Option<String>,
    pub commands: Vec<String>,
}

pub struct Api {
    agent: Agent,
    base: String,
    auth: String,
}

impl Api {
    pub fn new(port: u16, token: &str) -> Self {
        let config = Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(5)))
            .build();
        Self {
            agent: config.into(),
            base: format!("http://127.0.0.1:{port}"),
            auth: format!("Bearer {token}"),
        }
    }

    pub fn modules(&self) -> Result<Vec<ModuleRow>, String> {
        let url = format!("{}/modules", self.base);
        let request = self.agent.get(url.as_str());
        let request = request.header("Authorization", self.auth.as_str());
        let mut response = request.call().map_err(|e| e.to_string())?;
        let body = response.body_mut();
        let value: Value = body.read_json().map_err(|e| e.to_string())?;
        Ok(parse_modules(&value))
    }

    /// `start` or `stop` for one module (`POST /modules/{id}/{action}`).
    pub fn module_action(&self, id: &str, action: &str) -> Result<(), String> {
        let url = format!("{}/modules/{id}/{action}", self.base);
        let request = self.agent.post(url.as_str());
        let request = request.header("Authorization", self.auth.as_str());
        request.send_empty().map(drop).map_err(|e| e.to_string())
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
    })
}

/// Reads the answer of `GET /modules`. Items without an id are skipped.
pub fn parse_modules(value: &Value) -> Vec<ModuleRow> {
    match value.as_array() {
        Some(items) => items.iter().filter_map(parse_module).collect(),
        None => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
    }
}
