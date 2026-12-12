//! Bounded offline analysis of an already authorized file handle.

use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io::{self, BufReader, Chain, Cursor, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::alert::Alert;
use crate::analyzer::{Analyzer, Stats};
use crate::pcap::{read_full, PcapError, PcapReader};
use crate::pcapng::{self, Block};
use crate::rules::Rules;

pub const MAX_BYTES: u64 = 512 * 1024 * 1024;
const MAX_TIME: Duration = Duration::from_secs(60);
const MAX_TRACKED_KEYS: usize = 262_144;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stop {
    Cancelled,
    TimeLimit,
    SizeLimit,
    StateLimit,
    InvalidCapture,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Progress {
    pub bytes_read: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub stats: Stats,
    pub progress: Progress,
    pub packets_without_timestamp: usize,
    pub stopped: Option<Stop>,
    pub detail: Option<String>,
}

struct Budget<'a, F> {
    cancelled: &'a AtomicBool,
    deadline: Instant,
    total_bytes: u64,
    bytes_read: Cell<u64>,
    exceeded_size: Cell<bool>,
    last_progress: Cell<Instant>,
    progress: RefCell<F>,
}

impl<F: FnMut(Progress)> Budget<'_, F> {
    fn stop(&self) -> Option<Stop> {
        if self.cancelled.load(Ordering::Relaxed) {
            Some(Stop::Cancelled)
        } else if Instant::now() >= self.deadline {
            Some(Stop::TimeLimit)
        } else if self.exceeded_size.get() {
            Some(Stop::SizeLimit)
        } else {
            None
        }
    }

    fn current(&self) -> Progress {
        Progress {
            bytes_read: self.bytes_read.get(),
            total_bytes: self.total_bytes,
        }
    }

    fn publish(&self) {
        self.last_progress.set(Instant::now());
        (self.progress.borrow_mut())(self.current());
    }
}

struct Meter<'a, R, F> {
    reader: R,
    budget: &'a Budget<'a, F>,
}

impl<R: Read, F: FnMut(Progress)> Read for Meter<'_, R, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.budget.stop().is_some() {
            return Err(io::Error::other("capture analysis stopped"));
        }
        let remaining = MAX_BYTES - self.budget.bytes_read.get();
        let max_read = usize::try_from(remaining + 1)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let read = self.reader.read(&mut buf[..max_read])?;
        if read as u64 > remaining {
            self.budget.exceeded_size.set(true);
            return Err(io::Error::other("capture exceeds size limit"));
        }
        self.budget
            .bytes_read
            .set(self.budget.bytes_read.get() + read as u64);
        if self.budget.last_progress.get().elapsed() >= PROGRESS_INTERVAL {
            self.budget.publish();
        }
        Ok(read)
    }
}

type WithMagic<R> = Chain<Cursor<[u8; 4]>, R>;

enum Capture<R> {
    Classic(PcapReader<WithMagic<R>>),
    Ng(pcapng::Reader<WithMagic<R>>),
}

impl<R: Read> Capture<R> {
    fn open(mut reader: R) -> Result<Self, PcapError> {
        let mut magic = [0; 4];
        if !read_full(&mut reader, &mut magic)? {
            return Err(PcapError::Truncated);
        }
        let stream = Cursor::new(magic).chain(reader);
        if magic == pcapng::SECTION_HEADER {
            Ok(Self::Ng(pcapng::Reader::new(stream)))
        } else {
            Ok(Self::Classic(PcapReader::new(stream)?))
        }
    }

    fn next(&mut self) -> Result<Option<Block>, PcapError> {
        match self {
            Self::Classic(reader) => {
                let link_type = reader.link_type();
                Ok(reader
                    .next_packet()?
                    .map(|packet| Block::TimedPacket(link_type, packet)))
            }
            Self::Ng(reader) => reader.next_block(),
        }
    }
}

pub fn analyze(
    file: File,
    rules: &Rules,
    cancelled: &AtomicBool,
    progress: impl FnMut(Progress),
    alert: impl FnMut(Alert),
) -> io::Result<Report> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular capture file",
        ));
    }
    Ok(read_capture(
        BufReader::new(file),
        metadata.len(),
        MAX_TIME,
        rules,
        cancelled,
        progress,
        alert,
    ))
}

fn read_capture(
    reader: impl Read,
    total_bytes: u64,
    time: Duration,
    rules: &Rules,
    cancelled: &AtomicBool,
    progress: impl FnMut(Progress),
    mut alert: impl FnMut(Alert),
) -> Report {
    let now = Instant::now();
    let budget = Budget {
        cancelled,
        deadline: now + time,
        total_bytes,
        bytes_read: Cell::new(0),
        exceeded_size: Cell::new(total_bytes > MAX_BYTES),
        last_progress: Cell::new(now),
        progress: RefCell::new(progress),
    };
    budget.publish();
    let mut analyzer = Analyzer::new(rules.clone());
    let mut untimed = 0;
    let result: Result<_, PcapError> = (|| {
        if let Some(reason) = budget.stop() {
            return Ok(Some(reason));
        }
        let mut capture = Capture::open(Meter {
            reader,
            budget: &budget,
        })?;
        loop {
            if let Some(reason) = budget.stop() {
                return Ok(Some(reason));
            }
            if analyzer.tracked_keys() >= MAX_TRACKED_KEYS {
                return Ok(Some(Stop::StateLimit));
            }
            match capture.next()? {
                None => return Ok(budget.stop()),
                Some(Block::Metadata) => {}
                Some(Block::UntimedPacket) => untimed += 1,
                Some(Block::TimedPacket(link_type, packet)) => {
                    for finding in analyzer.packet(link_type, &packet) {
                        alert(finding);
                    }
                }
            }
        }
    })();
    let (stopped, detail) = match result {
        Ok(reason) => (reason, None),
        Err(error) => match budget.stop() {
            Some(reason) => (Some(reason), None),
            None => (Some(Stop::InvalidCapture), Some(error.to_string())),
        },
    };
    budget.publish();
    let mut stats = analyzer.stats().clone();
    stats.packets += untimed;
    Report {
        stats,
        progress: budget.current(),
        packets_without_timestamp: untimed,
        stopped,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::LINKTYPE_ETHERNET;
    use crate::test_util::pcap_file;

    fn u16_bytes(n: u16, big: bool) -> [u8; 2] {
        if big {
            n.to_be_bytes()
        } else {
            n.to_le_bytes()
        }
    }

    fn u32_bytes(n: u32, big: bool) -> [u8; 4] {
        if big {
            n.to_be_bytes()
        } else {
            n.to_le_bytes()
        }
    }

    fn block(stream: &mut Vec<u8>, id: u32, body: &[u8], big: bool) {
        let length = u32_bytes(12 + body.len() as u32, big);
        stream.extend(u32_bytes(id, big));
        stream.extend(length);
        stream.extend(body);
        stream.extend(length);
    }

    fn section(stream: &mut Vec<u8>, big: bool) {
        let fields = [
            u32_bytes(0x1a2b3c4d, big).as_slice(),
            &u16_bytes(1, big),
            &[0, 0],
            &[255; 8],
        ]
        .concat();
        block(stream, 0x0a0d0d0a, &fields, big);
        let interface = [
            u16_bytes(LINKTYPE_ETHERNET as u16, big).as_slice(),
            &[0, 0],
            &u32_bytes(65535, big),
            &u16_bytes(9, big),
            &u16_bytes(1, big),
            &[9, 0, 0, 0],
        ]
        .concat();
        block(stream, 1, &interface, big);
        let mut packet = vec![0; 8];
        packet.extend(u32_bytes(1_000_000_000, big));
        packet.extend(u32_bytes(4, big));
        packet.extend(u32_bytes(4, big));
        packet.extend([0; 4]);
        block(stream, 6, &packet, big);
        block(stream, 3, &[0; 4], big);
    }

    #[test]
    fn pcapng_switches_byte_order_and_counts_untimed_packets() {
        let mut raw = Vec::new();
        section(&mut raw, false);
        section(&mut raw, true);
        let mut reader = Capture::open(&raw[..]).unwrap();
        for _ in 0..2 {
            assert!(matches!(reader.next().unwrap(), Some(Block::Metadata)));
            assert!(matches!(reader.next().unwrap(), Some(Block::Metadata)));
            let Some(Block::TimedPacket(link, packet)) = reader.next().unwrap() else {
                panic!("expected timed packet")
            };
            assert!((packet.timestamp - 1.0).abs() < 1e-8);
            assert_eq!(link, LINKTYPE_ETHERNET);
            assert!(matches!(reader.next().unwrap(), Some(Block::UntimedPacket)));
        }
        let stats = report(&raw, raw.len() as u64, MAX_TIME, false);
        assert_eq!(stats.stopped, None);
        assert_eq!(stats.stats.packets, 4);
        assert_eq!(stats.packets_without_timestamp, 2);
        assert_eq!(stats.progress.bytes_read, raw.len() as u64);

        let broken = raw.len() - 1;
        raw[broken] ^= 1;
        let partial = report(&raw, raw.len() as u64, MAX_TIME, false);
        assert_eq!(partial.stopped, Some(Stop::InvalidCapture));
        assert_eq!(partial.stats.packets, 3);
    }

    fn report(bytes: &[u8], size: u64, time: Duration, cancel: bool) -> Report {
        read_capture(
            bytes,
            size,
            time,
            &Rules::default(),
            &AtomicBool::new(cancel),
            |_| {},
            |_| {},
        )
    }

    #[test]
    fn offline_limits_distinguish_size_time_and_cancellation() {
        let bytes = pcap_file(LINKTYPE_ETHERNET, &[(1.0, vec![0; 14])]);
        assert_eq!(
            report(&bytes, bytes.len() as u64, MAX_TIME, false)
                .stats
                .packets,
            1
        );
        assert_eq!(
            report(&bytes, MAX_BYTES + 1, MAX_TIME, false).stopped,
            Some(Stop::SizeLimit)
        );
        assert_eq!(
            report(&bytes, bytes.len() as u64, Duration::ZERO, false).stopped,
            Some(Stop::TimeLimit)
        );
        assert_eq!(
            report(&bytes, bytes.len() as u64, MAX_TIME, true).stopped,
            Some(Stop::Cancelled)
        );
    }
}
