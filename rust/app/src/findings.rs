//! Findings and scan progress taken from bus events.

use crate::events::BusEvent;
use serde_json::Value;

pub const MAX_FINDINGS: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub const ALL: [Self; 4] = [Self::Critical, Self::High, Self::Medium, Self::Low];

    pub fn parse(text: &str) -> Option<Self> {
        match text.to_ascii_lowercase().as_str() {
            "critical" => Some(Self::Critical),
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "low" => Some(Self::Low),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub seq: u64,
    pub severity: Severity,
    pub source: String,
    pub topic: String,
    pub rule: String,
    pub message: String,
    pub data: Value,
}

fn text_field(data: &Value, name: &str) -> String {
    match data.get(name).and_then(Value::as_str) {
        Some(text) => text.to_string(),
        None => String::new(),
    }
}

fn source_of(event: &BusEvent) -> String {
    if event.source.is_empty() {
        let prefix = event.topic.split('.').next();
        return prefix.unwrap_or("").to_string();
    }
    event.source.clone()
}

/// A finding is an event whose data has a string field `severity` with a known level.
/// The three modules have no common format yet, so `rule` and `message` may be empty.
pub fn finding_from(event: &BusEvent, seq: u64) -> Option<Finding> {
    let level = event.data.get("severity")?.as_str()?;
    let severity = Severity::parse(level)?;
    Some(Finding {
        seq,
        severity,
        source: source_of(event),
        topic: event.topic.clone(),
        rule: text_field(&event.data, "rule"),
        message: text_field(&event.data, "message"),
        data: event.data.clone(),
    })
}

/// Adds a finding and drops the oldest ones above the limit.
pub fn push_finding(list: &mut Vec<Finding>, finding: Finding) {
    list.push(finding);
    if list.len() > MAX_FINDINGS {
        let excess = list.len() - MAX_FINDINGS;
        list.drain(..excess);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanState {
    Running,
    Finished,
    Stopped,
    Failed,
    Interrupted,
}

/// A scan snapshot from a progress event, a terminal event, or a command reply.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanSnapshot {
    pub id: Option<String>,
    pub state: ScanState,
    pub scanned: u64,
    pub flagged: u64,
    pub skipped: u64,
    pub errors: u64,
    pub seconds: f64,
    pub partial: bool,
    pub truncated: bool,
    pub signature_version: Option<String>,
    pub coverage_reasons: Vec<(String, u64)>,
}

impl ScanSnapshot {
    pub fn from_data(data: &Value) -> Option<Self> {
        let state = match data.get("state")?.as_str()? {
            "running" => ScanState::Running,
            "finished" => ScanState::Finished,
            "stopped" => ScanState::Stopped,
            "failed" => ScanState::Failed,
            "interrupted" => ScanState::Interrupted,
            _ => return None,
        };
        let skipped = data.get("skipped").and_then(Value::as_u64).unwrap_or(0);
        let errors = data.get("errors")?.as_u64()?;
        let truncated = data
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        Some(Self {
            id: data.get("id").and_then(Value::as_str).map(str::to_string),
            state,
            scanned: data.get("scanned")?.as_u64()?,
            flagged: data.get("flagged")?.as_u64()?,
            skipped,
            errors,
            seconds: data.get("seconds")?.as_f64()?,
            partial: data
                .get("partial")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || matches!(state, ScanState::Stopped | ScanState::Interrupted)
                || skipped > 0
                || errors > 0
                || truncated,
            truncated,
            signature_version: data["signature_version"].as_str().map(str::to_string),
            coverage_reasons: data["coverage_reasons"]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(name, count)| Some((name.clone(), count.as_u64()?)))
                .collect(),
        })
    }

    pub fn from_event(event: &BusEvent) -> Option<Self> {
        match (event.topic.as_str(), Self::from_data(&event.data)?) {
            ("antivirus.progress", snapshot) if snapshot.state == ScanState::Running => {
                Some(snapshot)
            }
            ("antivirus.scan_done", snapshot) if snapshot.state != ScanState::Running => {
                Some(snapshot)
            }
            _ => None,
        }
    }
}

#[derive(Default)]
pub struct Filter {
    pub severity: Option<Severity>,
    pub source: String,
    pub text: String,
}

impl Filter {
    pub fn accepts(&self, finding: &Finding) -> bool {
        if self.severity.is_some_and(|level| level != finding.severity) {
            return false;
        }
        if !self.source.is_empty() && finding.source != self.source {
            return false;
        }
        let needle = self.text.trim().to_lowercase();
        if needle.is_empty() {
            return true;
        }
        let parts = [&finding.rule, &finding.message, &finding.topic];
        for part in parts {
            if part.to_lowercase().contains(&needle) {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event(topic: &str, source: &str, data: Value) -> BusEvent {
        BusEvent {
            topic: topic.to_string(),
            source: source.to_string(),
            data,
        }
    }

    fn make(source: &str, data: Value) -> Option<Finding> {
        finding_from(&event("x.y", source, data), 1)
    }

    fn sample(severity: &str, rule: &str, source: &str) -> Finding {
        let data = json!({"severity": severity, "rule": rule, "message": "m"});
        make(source, data).unwrap()
    }

    #[test]
    fn an_event_with_a_severity_is_a_finding() {
        let data = json!({"severity": "High", "rule": "ssh-bruteforce", "message": "many"});
        let found = make("log_hunter", data);
        let item = found.unwrap();
        assert_eq!(item.severity, Severity::High);
        assert_eq!(item.rule, "ssh-bruteforce");
        assert_eq!(item.message, "many");
        assert_eq!(item.source, "log_hunter");
        assert_eq!(item.topic, "x.y");
    }

    #[test]
    fn events_without_a_known_severity_are_not_findings() {
        assert!(make("a", json!({})).is_none());
        assert!(make("a", json!({"severity": 3})).is_none());
        assert!(make("a", json!({"severity": "huge"})).is_none());
        assert!(make("a", Value::Null).is_none());
    }

    #[test]
    fn an_empty_source_comes_from_the_topic() {
        let data = json!({"severity": "low"});
        let found = finding_from(&event("antivirus.threat", "", data), 1);
        assert_eq!(found.unwrap().source, "antivirus");
    }

    #[test]
    fn the_list_keeps_the_newest_findings() {
        let mut list = Vec::new();
        for seq in 0..(MAX_FINDINGS as u64 + 5) {
            let mut item = sample("low", "r", "m");
            item.seq = seq;
            push_finding(&mut list, item);
        }
        assert_eq!(list.len(), MAX_FINDINGS);
        assert_eq!(list[0].seq, 5);
    }

    #[test]
    fn terminal_snapshot_contains_final_counters() {
        let progress = event(
            "antivirus.progress",
            "antivirus",
            json!({
                "state": "running", "scanned": 0, "flagged": 0, "errors": 0, "seconds": 0
            }),
        );
        let done = event(
            "antivirus.scan_done",
            "antivirus",
            json!({
                "state": "finished", "scanned": 10, "flagged": 2, "skipped": 1,
                "errors": 1, "seconds": 1, "partial": true
            }),
        );
        assert_eq!(ScanSnapshot::from_event(&progress).unwrap().scanned, 0);
        let snapshot = ScanSnapshot::from_event(&done).unwrap();
        assert_eq!(snapshot.state, ScanState::Finished);
        assert_eq!(
            (
                snapshot.scanned,
                snapshot.flagged,
                snapshot.skipped,
                snapshot.errors
            ),
            (10, 2, 1, 1)
        );
        assert!(snapshot.partial);
    }

    #[test]
    fn old_snapshots_still_work_and_malformed_ones_are_rejected() {
        let old =
            json!({ "state": "stopped", "scanned": 10, "flagged": 2, "errors": 1, "seconds": 3.5 });
        let snapshot = ScanSnapshot::from_data(&old).unwrap();
        assert_eq!(snapshot.state, ScanState::Stopped);
        assert_eq!(snapshot.skipped, 0);
        assert!(snapshot.partial);
        assert!(ScanSnapshot::from_data(&json!({"state": "stopped"})).is_none());
        assert!(ScanSnapshot::from_event(&event("other", "", old)).is_none());
    }

    #[test]
    fn the_filter_checks_level_module_and_text() {
        let item = sample("high", "SSH-Brute", "log_hunter");
        assert!(Filter::default().accepts(&item));
        let mut filter = Filter {
            severity: Some(Severity::Low),
            ..Filter::default()
        };
        assert!(!filter.accepts(&item));
        filter.severity = Some(Severity::High);
        assert!(filter.accepts(&item));
        filter.source = "net_analyzer".to_string();
        assert!(!filter.accepts(&item));
        filter.source = "log_hunter".to_string();
        filter.text = " ssh-brute ".to_string();
        assert!(filter.accepts(&item));
        filter.text = "nothing".to_string();
        assert!(!filter.accepts(&item));
    }
}
