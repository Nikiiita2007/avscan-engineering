use crate::{
    files::Budget,
    state::{nonce, State},
};
use anyhow::{anyhow, ensure, Result};
use avscan_module_kit::Out;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;

pub const CHANNELS: [&str; 3] = ["Application", "System", "Security"];
pub const BATCH_TOPIC: &str = "windows_event_adapter.batch";
pub const ACK_TOPIC: &str = "log_hunter.windows_ack";
pub const OUTBOX_LIMIT: usize = 32;
const MAX_PAGES_PER_CHANNEL: usize = 4;
const OUTBOX_PREFIX: &str = "outbox-";

pub fn valid_batch_id(id: &str) -> bool {
    id.len() <= 80 && !id.is_empty() && id.bytes().all(|c| c.is_ascii_digit() || c == b'-')
}

fn outbox_file(id: &str) -> String {
    format!("{OUTBOX_PREFIX}{id}.json")
}

fn outbox(state: &State, acks: &Mutex<BTreeSet<String>>) -> Result<Vec<String>> {
    let acks = std::mem::take(
        &mut *acks
            .lock()
            .map_err(|_| anyhow!("event acknowledgements unavailable"))?,
    );
    let mut names = Vec::new();
    for entry in fs::read_dir(&state.directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(id) = name
            .to_str()
            .and_then(|name| name.strip_prefix(OUTBOX_PREFIX))
            .and_then(|name| name.strip_suffix(".json"))
            .filter(|id| valid_batch_id(id))
        else {
            continue;
        };
        if acks.contains(id) {
            fs::remove_file(entry.path())?;
        } else {
            names.push(id.to_string());
            ensure!(
                names.len() <= OUTBOX_LIMIT,
                "too many queued Windows event pages"
            );
        }
    }
    names.sort_unstable();
    Ok(names)
}

#[cfg(any(windows, test))]
const MAX_BATCH: usize = 64;

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
struct Cursor {
    id: u64,
    ticks: u64,
}

#[derive(Clone, Serialize)]
struct Record {
    record_id: u64,
    event_id: u16,
    provider: String,
    timestamp_unix_ms: u64,
    #[cfg(any(windows, test))]
    #[serde(skip)]
    clock: u64,
}

impl Record {
    #[cfg(any(windows, test))]
    fn cursor(&self) -> Cursor {
        Cursor {
            id: self.record_id,
            ticks: self.clock,
        }
    }
}

struct Batch {
    records: Vec<Record>,
    more: bool,
    gap: Option<&'static str>,
    initial: bool,
    next: Option<Cursor>,
    newest: Option<Cursor>,
}

pub fn channels(config: &Value) -> Result<Vec<String>> {
    let Some(value) = config.get("channels") else {
        return Ok(CHANNELS.iter().map(|name| name.to_string()).collect());
    };
    let list = value
        .as_array()
        .ok_or_else(|| anyhow!("channels must be an array"))?;
    ensure!(
        !list.is_empty() && list.len() <= CHANNELS.len(),
        "invalid channel count"
    );
    let mut selected = Vec::new();
    for item in list {
        let name = item
            .as_str()
            .ok_or_else(|| anyhow!("channel must be a string"))?;
        ensure!(
            CHANNELS.contains(&name),
            "unsupported Windows log channel: {name}"
        );
        ensure!(
            !selected.iter().any(|entry| entry == name),
            "duplicate channel: {name}"
        );
        selected.push(name.to_string());
    }
    Ok(selected)
}

pub fn collect(
    module: &str,
    state: &State,
    channels: &[String],
    out: &Out,
    stop: &AtomicBool,
    acks: &Mutex<BTreeSet<String>>,
) -> Result<Value> {
    collect_with(state, channels, stop, acks, read_channel, |payload| {
        out.event(module, BATCH_TOPIC, payload)?;
        Ok(())
    })
}

fn collect_with(
    state: &State,
    channels: &[String],
    stop: &AtomicBool,
    acks: &Mutex<BTreeSet<String>>,
    mut read: impl FnMut(&str, Option<Cursor>, &Budget<'_>) -> Result<Batch>,
    mut publish: impl FnMut(Value) -> Result<()>,
) -> Result<Value> {
    let budget = Budget::new(stop);
    let mut cursors: BTreeMap<String, Cursor> = state.read("checkpoints.json")?.unwrap_or_default();
    let pending = outbox(state, acks)?;
    let mut pending_count = pending.len();
    let mut pending_channels = BTreeMap::<String, usize>::new();

    // Replay before fetching fresh records. Cursor writes precede publishing, so a failed
    // write or process exit cannot make an unacknowledged page disappear.
    for id in pending {
        budget.check()?;
        if let Some(page) = state.read::<Value>(&outbox_file(&id))? {
            if let Some(channel) = page["channel"].as_str() {
                *pending_channels.entry(channel.to_string()).or_default() += 1;
            }
            publish(page)?;
        }
    }

    let mut summaries = Vec::new();
    let mut emitted = 0;
    let mut partial = false;
    let mut backlog = false;
    for channel in channels {
        let mut channel_records = 0;
        let mut newest = None;
        let mut more = false;
        let mut gap = None;
        let mut initial = false;
        let mut error = None;
        let mut access_denied = false;
        for _ in 0..MAX_PAGES_PER_CHANNEL {
            if pending_count == OUTBOX_LIMIT {
                more = true;
                break;
            }
            if let Err(failure) = budget.check() {
                error = Some(failure.to_string());
                break;
            }
            let batch = match read(channel, cursors.get(channel).copied(), &budget) {
                Ok(batch) => batch,
                Err(failure) => {
                    access_denied = failure
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied);
                    error = Some(failure.to_string());
                    break;
                }
            };
            newest = batch.newest;
            let count = batch.records.len();
            more = batch.more;
            gap = gap.or(batch.gap);
            initial |= batch.initial;
            let stored = if count > 0 || batch.gap.is_some() {
                let id = nonce();
                let page = json!({
                    "batch_id": id, "channel": channel, "records": batch.records,
                    "gap": batch.gap, "more": more, "initial_tail": batch.initial,
                });
                state.write(&outbox_file(&id), &page, false)?;
                pending_count += 1;
                *pending_channels.entry(channel.clone()).or_default() += 1;
                Some(page)
            } else {
                None
            };
            if let Some(cursor) = batch.next {
                if cursors.get(channel) != Some(&cursor) {
                    cursors.insert(channel.clone(), cursor);
                    state.write("checkpoints.json", &cursors, true)?;
                }
            }
            if let Some(page) = stored {
                publish(page)?;
            }
            channel_records += count;
            if !more {
                break;
            }
        }
        emitted += channel_records;
        partial |= gap.is_some() || error.is_some();
        backlog |= more;
        let lag = newest
            .zip(cursors.get(channel))
            .and_then(|(latest, checkpoint)| {
                (latest.id >= checkpoint.id && latest.ticks >= checkpoint.ticks).then(|| {
                    (
                        latest.id - checkpoint.id,
                        (latest.ticks - checkpoint.ticks) / 10_000,
                    )
                })
            });
        let mut summary = json!({
            "channel": channel, "records": channel_records, "more": more,
            "gap": gap, "initial_tail": initial,
            "access_denied": access_denied,
            "pending_batches": pending_channels.get(channel).copied().unwrap_or_default(),
            "unread_record_span": lag.map(|(span, _)| span),
            "read_lag_ms": lag.map(|(_, ms)| ms),
        });
        if let Some(error) = error {
            summary["error"] = json!(error);
        }
        summaries.push(summary);
    }
    Ok(json!({
        "state": if partial { "partial" } else { "collected" },
        "records": emitted, "channels": summaries, "backlog": backlog,
        "pending_batches": pending_count, "queue_full": pending_count == OUTBOX_LIMIT,
    }))
}

#[cfg(not(windows))]
fn read_channel(_: &str, _: Option<Cursor>, _: &Budget<'_>) -> Result<Batch> {
    anyhow::bail!("Windows Event Log is available on Windows");
}

/// Selects a bounded window even if the channel rolled over or was cleared.
#[cfg(any(windows, test))]
fn read_batch(
    previous: Option<Cursor>,
    mut query: impl FnMut(&str, bool, usize) -> Result<Vec<Record>>,
) -> Result<Batch> {
    let Some(previous) = previous else {
        let mut records = query("*", true, MAX_BATCH)?;
        records.reverse();
        return Ok(Batch {
            next: records.last().map(Record::cursor),
            newest: records.last().map(Record::cursor),
            records,
            more: false,
            gap: None,
            initial: true,
        });
    };
    let Some(latest) = query("*", true, 1)?.pop() else {
        return Ok(Batch {
            records: vec![],
            next: None,
            newest: None,
            more: false,
            gap: None,
            initial: false,
        });
    };
    let oldest = query("*", false, 1)?.pop();
    let oldest_id = oldest
        .as_ref()
        .map_or(latest.record_id, |record| record.record_id);
    let mut gap = None;
    let start = if latest.record_id < previous.id {
        gap = Some("channel_reset");
        None
    } else if oldest_id > previous.id {
        if oldest_id > previous.id.saturating_add(1) {
            gap = Some("records_expired");
        }
        Some(previous.id)
    } else {
        let at_cursor = format!("*[System[EventRecordID = {}]]", previous.id);
        let same_record = query(&at_cursor, false, 1)?
            .pop()
            .is_some_and(|record| record.cursor() == previous);
        if same_record {
            Some(previous.id)
        } else {
            gap = Some("checkpoint_changed_or_missing");
            None
        }
    };
    let mut records = if let Some(start) = start {
        query(
            &format!("*[System[EventRecordID > {start}]]"),
            false,
            MAX_BATCH + 1,
        )?
    } else {
        query("*", true, MAX_BATCH)?
    };
    let more = records.len() > MAX_BATCH;
    if start.is_none() {
        records.reverse();
    }
    records.truncate(MAX_BATCH);
    let next = records.last().map(Record::cursor);
    Ok(Batch {
        records,
        next,
        newest: Some(latest.cursor()),
        more,
        gap,
        initial: false,
    })
}

#[cfg(windows)]
fn read_channel(channel: &str, previous: Option<Cursor>, budget: &Budget<'_>) -> Result<Batch> {
    use std::{io, mem, ptr};
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS};
    use windows_sys::Win32::System::EventLog::*;

    struct Handle(EVT_HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // Each handle is scoped to the calling thread and closed once.
            unsafe { EvtClose(self.0) };
        }
    }
    fn checked_handle(raw: EVT_HANDLE) -> Result<Handle> {
        if raw == 0 {
            Err(io::Error::last_os_error().into())
        } else {
            Ok(Handle(raw))
        }
    }
    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }
    fn render(event: &Handle, context: &Handle) -> Result<Record> {
        const MAX_RENDER: u32 = 64 * 1024;
        const WINDOWS_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
        let mut used = 0;
        let mut count = 0;
        // The null-buffer call reports the space required for the selected fields.
        if unsafe {
            EvtRender(
                context.0,
                event.0,
                EvtRenderEventValues,
                0,
                ptr::null_mut(),
                &mut used,
                &mut count,
            )
        } == 0
        {
            let error = io::Error::last_os_error();
            ensure!(
                error.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32),
                "{error}"
            );
        }
        ensure!(
            used > 0 && used <= MAX_RENDER,
            "system properties exceed the render limit"
        );
        let mut buffer =
            vec![EVT_VARIANT::default(); (used as usize).div_ceil(mem::size_of::<EVT_VARIANT>())];
        let capacity = used;
        // The vector provides EVT_VARIANT alignment and at least capacity bytes.
        if unsafe {
            EvtRender(
                context.0,
                event.0,
                EvtRenderEventValues,
                capacity,
                buffer.as_mut_ptr().cast(),
                &mut used,
                &mut count,
            )
        } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        ensure!(
            count == 4
                && count as usize <= buffer.len()
                && used as usize >= count as usize * mem::size_of::<EVT_VARIANT>()
                && used <= capacity,
            "unexpected system property layout"
        );
        let [record, time, event_id, provider] = &buffer[..4] else {
            unreachable!("the selected render context has four fields");
        };
        ensure!(
            record.Type == EvtVarTypeUInt64 as u32
                && time.Type == EvtVarTypeFileTime as u32
                && event_id.Type == EvtVarTypeUInt16 as u32,
            "unexpected system property type"
        );
        // The tags above identify the initialized union fields.
        let (id, ticks, code) = unsafe {
            (
                record.Anonymous.UInt64Val,
                time.Anonymous.FileTimeVal,
                event_id.Anonymous.UInt16Val,
            )
        };
        let source = if provider.Type == EvtVarTypeString as u32 {
            // Windows supplies an in-buffer UTF-16 pointer. Bound the view before dereferencing.
            let name = unsafe { provider.Anonymous.StringVal };
            let start = buffer.as_ptr() as usize;
            let finish = start + used as usize;
            let address = name as usize;
            if address >= start
                && address < finish
                && address.is_multiple_of(mem::align_of::<u16>())
            {
                let max = ((finish - address) / mem::size_of::<u16>()).min(160);
                let units = unsafe { std::slice::from_raw_parts(name, max) };
                let end = units
                    .iter()
                    .position(|&unit| unit == 0)
                    .unwrap_or(units.len());
                String::from_utf16_lossy(&units[..end])
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        Ok(Record {
            record_id: id,
            event_id: code,
            provider: source,
            timestamp_unix_ms: ticks.saturating_sub(WINDOWS_UNIX_EPOCH) / 10_000,
            clock: ticks,
        })
    }

    // Only the three fixed local channel names are admitted by configuration.
    let channel = wide(channel);
    let paths = [
        "Event/System/EventRecordID",
        "Event/System/TimeCreated/@SystemTime",
        "Event/System/EventID",
        "Event/System/Provider/@Name",
    ]
    .map(wide);
    let pointers = paths.each_ref().map(|path| path.as_ptr());
    let context = checked_handle(unsafe {
        EvtCreateRenderContext(
            pointers.len() as u32,
            pointers.as_ptr(),
            EvtRenderContextValues,
        )
    })?;
    read_batch(previous, |filter, reverse, limit| {
        budget.check()?;
        let filter = wide(filter);
        let flags = EvtQueryChannelPath
            | if reverse {
                EvtQueryReverseDirection
            } else {
                EvtQueryForwardDirection
            };
        let query =
            checked_handle(unsafe { EvtQuery(0, channel.as_ptr(), filter.as_ptr(), flags) })?;
        let mut records = Vec::new();
        while records.len() < limit {
            budget.check()?;
            let mut handles = [0; 16];
            let requested = (limit - records.len()).min(handles.len()) as u32;
            let mut count = 0;
            // Each returned handle belongs to this query and is closed by Handle.
            if unsafe { EvtNext(query.0, requested, handles.as_mut_ptr(), 500, 0, &mut count) } == 0
            {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                    break;
                }
                return Err(error.into());
            }
            let events = handles
                .into_iter()
                .filter(|&handle| handle != 0)
                .map(Handle)
                .collect::<Vec<_>>();
            ensure!(
                count > 0 && count <= requested && events.len() == count as usize,
                "unexpected event count"
            );
            for event in events {
                budget.check()?;
                records.push(render(&event, &context)?);
            }
        }
        Ok(records)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect_fixture(rows: &[Record], cursor: Option<Cursor>) -> Batch {
        read_batch(cursor, |filter, reverse, limit| {
            let matches = |record: &&Record| {
                if filter == "*" {
                    return true;
                }
                let index = filter
                    .trim_end_matches(']')
                    .split(' ')
                    .next_back()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap();
                if filter.contains(" > ") {
                    record.record_id > index
                } else {
                    record.record_id == index
                }
            };
            let mut matching: Vec<_> = rows.iter().filter(matches).cloned().collect();
            if reverse {
                matching.reverse();
            }
            matching.truncate(limit);
            Ok(matching)
        })
        .unwrap()
    }

    fn records(range: std::ops::RangeInclusive<u64>, generation: u64) -> Vec<Record> {
        range
            .map(|id| Record {
                record_id: id,
                event_id: 1,
                provider: "test".into(),
                timestamp_unix_ms: id,
                clock: id + generation,
            })
            .collect()
    }

    #[test]
    fn drains_multiple_pages_and_replays_until_acknowledged() {
        let path = std::env::temp_dir().join(format!("avscan-windows-{}", nonce()));
        let state = State::open(&path).unwrap();
        let channels = vec!["Application".to_string()];
        let initial = BTreeMap::from([("Application", records(100..=100, 0)[0].cursor())]);
        state.write("checkpoints.json", &initial, false).unwrap();
        let live = records(1..=230, 0);
        let stop = AtomicBool::new(false);
        let acks = Mutex::new(BTreeSet::new());
        let mut sent = Vec::new();
        let summary = collect_with(
            &state,
            &channels,
            &stop,
            &acks,
            |_, cursor, _| Ok(collect_fixture(&live, cursor)),
            |page| {
                sent.push(page);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(summary["records"], 130);
        assert_eq!(summary["pending_batches"], 3);
        assert_eq!(sent.len(), 3);
        assert!(!summary["backlog"].as_bool().unwrap());
        let cursor: BTreeMap<String, Cursor> = state.read("checkpoints.json").unwrap().unwrap();
        assert_eq!(cursor["Application"].id, 230);
        acks.lock()
            .unwrap()
            .insert(sent[0]["batch_id"].as_str().unwrap().to_string());
        let mut replayed = Vec::new();
        let summary = collect_with(
            &state,
            &channels,
            &stop,
            &acks,
            |_, cursor, _| Ok(collect_fixture(&live, cursor)),
            |page| {
                replayed.push(page);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(summary["records"], 0);
        assert_eq!(summary["pending_batches"], 2);
        assert_eq!(replayed, sent[1..]);
        drop(state);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn starts_at_tail_and_resumes_with_bounded_ordered_batches() {
        let initial = collect_fixture(&records(1..=100, 0), None);
        assert!(initial.initial);
        assert_eq!(initial.records.len(), MAX_BATCH);
        assert_eq!(initial.records[0].record_id, 37);
        let rows = records(1..=230, 0);
        let page = collect_fixture(&rows, initial.next);
        assert!(page.more);
        assert_eq!(page.records[0].record_id, 101);
        assert_eq!(page.next.unwrap().id, 164);
        let next = collect_fixture(&rows, page.next);
        let end = collect_fixture(&rows, next.next);
        assert!(!end.more);
        assert_eq!(end.next.unwrap().id, 230);
    }

    #[test]
    fn reports_retention_and_reset_gaps() {
        let previous = records(100..=100, 0)[0].cursor();
        for (range, generation, reason) in [
            (103..=190, 0, "records_expired"),
            (1..=10, 1000, "channel_reset"),
            (1..=220, 1000, "checkpoint_changed_or_missing"),
        ] {
            let rows = records(range, generation);
            let page = collect_fixture(&rows, Some(previous));
            assert_eq!(page.gap, Some(reason));
            assert!(page.records.len() <= MAX_BATCH);
            let following = collect_fixture(&rows, page.next);
            assert!(following.gap.is_none());
        }
    }
}
