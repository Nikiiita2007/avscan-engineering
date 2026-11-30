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

/// Progress of `scan.full` from the event `antivirus.progress`.
#[derive(Debug, Clone, PartialEq)]
pub struct Progress {
    pub state: String,
    pub scanned: u64,
    pub flagged: u64,
    pub errors: u64,
    pub seconds: f64,
}

fn number(data: &Value, name: &str) -> u64 {
    data.get(name).and_then(Value::as_u64).unwrap_or(0)
}

pub fn progress_from(event: &BusEvent) -> Option<Progress> {
    if event.topic != "antivirus.progress" {
        return None;
    }
    let data = &event.data;
    Some(Progress {
        state: text_field(data, "state"),
        scanned: number(data, "scanned"),
        flagged: number(data, "flagged"),
        errors: number(data, "errors"),
        seconds: data.get("seconds").and_then(Value::as_f64).unwrap_or(0.0),
    })
}

/// The final state (`finished` or `stopped`) from the event `antivirus.scan_done`.
pub fn scan_done_state(event: &BusEvent) -> Option<String> {
    if event.topic != "antivirus.scan_done" {
        return None;
    }
    Some(text_field(&event.data, "state"))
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
    fn progress_and_done_are_read() {
        let data = json!({
            "state": "running", "scanned": 10, "flagged": 2, "errors": 1, "seconds": 3.5
        });
        let progress = progress_from(&event("antivirus.progress", "antivirus", data));
        let progress = progress.unwrap();
        assert_eq!(progress.scanned, 10);
        assert_eq!(progress.flagged, 2);
        assert_eq!(progress.errors, 1);
        assert_eq!(progress.state, "running");
        assert!(progress_from(&event("other", "", json!({}))).is_none());
        let data = json!({"state": "finished"});
        let done = event("antivirus.scan_done", "antivirus", data);
        assert_eq!(scan_done_state(&done).as_deref(), Some("finished"));
        assert!(scan_done_state(&event("a.b", "", json!({}))).is_none());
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
