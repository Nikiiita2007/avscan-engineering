//! Live events of the orchestrator: the Server-Sent Events stream and its parser.

use crate::api::Api;
use crate::text;
use crate::worker::{emit, Event};

use eframe::egui;
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use ureq::Agent;

/// One event of the bus: `{topic, source, data}`.
#[derive(Debug, Clone, PartialEq)]
pub struct BusEvent {
    pub topic: String,
    pub source: String,
    pub data: Value,
}

/// Reads a bus event from JSON. Events without a topic are skipped.
pub fn bus_event(value: &Value) -> Option<BusEvent> {
    let topic = value.get("topic")?.as_str()?.to_string();
    let source = value.get("source").and_then(Value::as_str);
    let data = value.get("data").cloned();
    Some(BusEvent {
        topic,
        source: source.unwrap_or("").to_string(),
        data: data.unwrap_or(Value::Null),
    })
}

/// Collects the lines of one Server-Sent Event.
#[derive(Default)]
pub struct SseParser {
    name: String,
    data: String,
}

impl SseParser {
    /// Takes one line without its line break. An empty line ends the event and returns it.
    pub fn feed(&mut self, line: &str) -> Option<(String, String)> {
        if line.is_empty() {
            if self.name.is_empty() && self.data.is_empty() {
                return None;
            }
            let name = std::mem::take(&mut self.name);
            let data = std::mem::take(&mut self.data);
            return Some((name, data));
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        match field {
            "event" => self.name = value.to_string(),
            "data" => {
                if !self.data.is_empty() {
                    self.data.push('\n');
                }
                self.data.push_str(value);
            }
            _ => {}
        }
        None
    }
}

pub enum Frame {
    Event(BusEvent),
    Lagged(u64),
}

/// Turns a finished Server-Sent Event into something the window understands.
pub fn frame_from(name: &str, data: &str) -> Option<Frame> {
    let value: Value = serde_json::from_str(data).ok()?;
    match name {
        "module_event" => bus_event(&value).map(Frame::Event),
        "lagged" => {
            let dropped = value.get("dropped").and_then(Value::as_u64);
            Some(Frame::Lagged(dropped.unwrap_or(0)))
        }
        _ => None,
    }
}

struct Target {
    url: String,
    auth: String,
}

struct Sink {
    tx: Sender<Event>,
    ctx: egui::Context,
    stop: Arc<AtomicBool>,
}

impl Sink {
    fn send(&self, event: Event) {
        emit(&self.tx, &self.ctx, event);
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }
}

/// Starts the reader thread. It reconnects with a growing pause until `stop` is set.
pub fn spawn(api: &Api, tx: Sender<Event>, ctx: egui::Context, stop: Arc<AtomicBool>) {
    let target = Target {
        url: format!("{}/events", api.base()),
        auth: api.auth().to_string(),
    };
    let sink = Sink { tx, ctx, stop };
    thread::spawn(move || run(&target, &sink));
}

fn reconnect_text(reason: &str, pause: u64) -> String {
    let lost = text::STREAM_LOST;
    let retry = text::RETRY;
    let unit = text::UNIT_SECONDS;
    format!("{lost} ({reason}). {retry} {pause} {unit}")
}

fn run(target: &Target, sink: &Sink) {
    let agent: Agent = Agent::config_builder().proxy(None).build().into();
    let mut pause = 1;
    while !sink.stopped() {
        let mut connected = false;
        let result = stream_once(&agent, target, sink, &mut connected);
        if sink.stopped() {
            break;
        }
        if connected {
            pause = 1;
        }
        let reason = match result {
            Ok(()) => String::new(),
            Err(text) => text,
        };
        sink.send(Event::Stream(reconnect_text(&reason, pause)));
        thread::sleep(Duration::from_secs(pause));
        pause = (pause * 2).min(30);
    }
}

fn stream_once(
    agent: &Agent,
    target: &Target,
    sink: &Sink,
    connected: &mut bool,
) -> Result<(), String> {
    let request = agent.get(target.url.as_str());
    let request = request.header("Authorization", target.auth.as_str());
    let response = request.call().map_err(|e| e.to_string())?;
    *connected = true;
    sink.send(Event::Stream(text::STREAM_OK.to_string()));
    let reader = BufReader::new(response.into_body().into_reader());
    let mut parser = SseParser::default();
    for line in reader.lines() {
        if sink.stopped() {
            return Ok(());
        }
        let line = line.map_err(|e| e.to_string())?;
        let Some((name, data)) = parser.feed(&line) else {
            continue;
        };
        match frame_from(&name, &data) {
            Some(Frame::Event(event)) => sink.send(Event::Bus(event)),
            Some(Frame::Lagged(count)) => sink.send(Event::Lagged(count)),
            None => {}
        }
    }
    Err(text::STREAM_CLOSED.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn feed_all(parser: &mut SseParser, lines: &[&str]) -> Vec<(String, String)> {
        let mut done = Vec::new();
        for line in lines {
            if let Some(event) = parser.feed(line) {
                done.push(event);
            }
        }
        done
    }

    #[test]
    fn an_event_ends_with_an_empty_line() {
        let mut parser = SseParser::default();
        let done = feed_all(&mut parser, &["event: x", "data: {}", ""]);
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].0, "x");
        assert_eq!(done[0].1, "{}");
    }

    #[test]
    fn comments_and_empty_lines_alone_give_nothing() {
        let mut parser = SseParser::default();
        let done = feed_all(&mut parser, &[": keep-alive", "", ": again", ""]);
        assert!(done.is_empty());
    }

    #[test]
    fn several_data_lines_are_joined() {
        let mut parser = SseParser::default();
        let done = feed_all(&mut parser, &["data: one", "data: two", ""]);
        assert_eq!(done[0].1, "one\ntwo");
    }

    #[test]
    fn a_module_event_is_understood() {
        let value = json!({
            "topic": "antivirus.threat", "source": "antivirus", "data": {"rule": "r"}
        });
        let text = value.to_string();
        let Some(Frame::Event(event)) = frame_from("module_event", &text) else {
            panic!("not an event");
        };
        assert_eq!(event.topic, "antivirus.threat");
        assert_eq!(event.source, "antivirus");
        assert_eq!(event.data["rule"], "r");
    }

    #[test]
    fn lagged_and_broken_frames() {
        let Some(Frame::Lagged(count)) = frame_from("lagged", "{\"dropped\":7}") else {
            panic!("not lagged");
        };
        assert_eq!(count, 7);
        assert!(frame_from("module_event", "not json").is_none());
        assert!(frame_from("other", "{}").is_none());
    }

    #[test]
    fn an_event_without_a_topic_is_skipped() {
        assert!(bus_event(&json!({"source": "x"})).is_none());
        let event = bus_event(&json!({"topic": "t"})).unwrap();
        assert_eq!(event.source, "");
        assert_eq!(event.data, Value::Null);
    }
}
