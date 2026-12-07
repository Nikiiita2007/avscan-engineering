use crate::{files::Budget, state::State};
use anyhow::{anyhow, ensure, Result};
use avscan_module_kit::Out;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;

pub const CHANNELS: [&str; 3] = ["Application", "System", "Security"];
pub const BATCH_TOPIC: &str = "windows_event_adapter.batch";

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
    level: u8,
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
}

pub fn channels(config: &Value) -> Result<Vec<String>> {
    let Some(value) = config.get("channels") else {
        return Ok(CHANNELS[..2].iter().map(|name| name.to_string()).collect());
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
) -> Result<Value> {
    let budget = Budget::new(stop);
    let mut cursors: BTreeMap<String, Cursor> = state.read("checkpoints.json")?.unwrap_or_default();
    let mut summaries = Vec::new();
    let mut emitted = 0;
    let mut partial = false;
    for channel in channels {
        budget.check()?;
        let batch = match read_channel(channel, cursors.get(channel).copied(), &budget) {
            Ok(batch) => batch,
            Err(error) => {
                summaries.push(json!({"channel":channel, "error":error.to_string()}));
                partial = true;
                continue;
            }
        };
        let count = batch.records.len();
        if count > 0 || batch.gap.is_some() {
            out.event(
                module,
                BATCH_TOPIC,
                json!({
                    "channel": channel, "records": batch.records, "gap": batch.gap,
                    "more": batch.more, "initial_tail": batch.initial,
                }),
            )?;
        }
        // The batch is handed off before the saved position advances. Consumers
        // may see the same record again if the process exits between these steps.
        if let Some(cursor) = batch.next {
            if cursors.get(channel) != Some(&cursor) {
                cursors.insert(channel.clone(), cursor);
                state.write("checkpoints.json", &cursors, true)?;
            }
        }
        emitted += count;
        partial |= batch.gap.is_some();
        summaries.push(json!({
            "channel": channel, "records": count, "more": batch.more,
            "gap": batch.gap, "initial_tail": batch.initial,
        }));
    }
    Ok(json!({
        "state": if partial { "partial" } else { "collected" },
        "records": emitted, "channels": summaries,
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
        ensure!(raw != 0, "{}", io::Error::last_os_error());
        Ok(Handle(raw))
    }
    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }
    fn render(event: &Handle, context: &Handle) -> Result<Record> {
        const MAX_RENDER: u32 = 64 * 1024;
        const WINDOWS_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
        let mut used = 0;
        let mut count = 0;
        // The null-buffer call reports the space required for system properties.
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
            count == EvtSystemPropertyIdEND as u32
                && count as usize <= buffer.len()
                && used as usize >= count as usize * mem::size_of::<EVT_VARIANT>()
                && used <= capacity,
            "unexpected system property layout"
        );
        let record = &buffer[EvtSystemEventRecordId as usize];
        let time = &buffer[EvtSystemTimeCreated as usize];
        let event_id = &buffer[EvtSystemEventID as usize];
        let level = &buffer[EvtSystemLevel as usize];
        let provider = &buffer[EvtSystemProviderName as usize];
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
        let rank = if level.Type == EvtVarTypeByte as u32 {
            unsafe { level.Anonymous.ByteVal }
        } else {
            0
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
            level: rank,
            provider: source,
            timestamp_unix_ms: ticks.saturating_sub(WINDOWS_UNIX_EPOCH) / 10_000,
            clock: ticks,
        })
    }

    // Only the three fixed local channel names are admitted by configuration.
    let channel = wide(channel);
    let context =
        checked_handle(unsafe { EvtCreateRenderContext(0, ptr::null(), EvtRenderContextSystem) })?;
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
            let mut handle = 0;
            let mut count = 0;
            if unsafe { EvtNext(query.0, 1, &mut handle, 500, 0, &mut count) } == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                    break;
                }
                return Err(error.into());
            }
            let event = checked_handle(handle)?;
            ensure!(count == 1, "unexpected event count");
            records.push(render(&event, &context)?);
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
                level: 4,
                provider: "test".into(),
                timestamp_unix_ms: id,
                clock: id + generation,
            })
            .collect()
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
