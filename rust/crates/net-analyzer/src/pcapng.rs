//! Streaming PCAPNG reader. Only time-stamped packets enter the timing rules.

use std::io::{self, Read};

use crate::pcap::{read_full, Packet, PcapError, MAX_PACKET_LEN};

pub const SECTION_HEADER: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];
const MAX_INTERFACES: usize = 65_536;

#[derive(Clone, Copy)]
struct ByteOrder(bool);

impl ByteOrder {
    fn u16(self, bytes: &[u8]) -> u16 {
        let bytes = [bytes[0], bytes[1]];
        if self.0 {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        }
    }

    fn u32(self, bytes: &[u8]) -> u32 {
        let bytes = bytes[..4].try_into().expect("fixed PCAPNG field");
        if self.0 {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    }

    fn i64(self, bytes: [u8; 8]) -> i64 {
        if self.0 {
            i64::from_be_bytes(bytes)
        } else {
            i64::from_le_bytes(bytes)
        }
    }
}

fn required<const N: usize>(reader: &mut impl Read) -> Result<[u8; N], PcapError> {
    let mut bytes = [0; N];
    if read_full(reader, &mut bytes)? {
        Ok(bytes)
    } else {
        Err(PcapError::Truncated)
    }
}

fn discard(reader: &mut impl Read, count: u64) -> Result<(), PcapError> {
    if io::copy(&mut reader.take(count), &mut io::sink())? == count {
        Ok(())
    } else {
        Err(PcapError::Truncated)
    }
}

#[derive(Clone, Copy)]
struct Interface {
    link_type: u32,
    snap_len: u32,
    tick_seconds: f64,
    offset_seconds: i64,
}

fn read_interface(
    reader: &mut impl Read,
    order: ByteOrder,
    mut remaining: u32,
) -> Result<Interface, PcapError> {
    if remaining < 8 {
        return Err(PcapError::InvalidBlock("interface description"));
    }
    let fields = required::<8>(reader)?;
    remaining -= 8;
    let mut interface = Interface {
        link_type: u32::from(order.u16(&fields)),
        snap_len: order.u32(&fields[4..]),
        tick_seconds: 1e-6,
        offset_seconds: 0,
    };
    while remaining != 0 {
        let option = required::<4>(reader)?;
        remaining -= 4;
        let code = order.u16(&option);
        let len = u32::from(order.u16(&option[2..]));
        let padded = len.next_multiple_of(4);
        if padded > remaining {
            return Err(PcapError::InvalidBlock("interface option length"));
        }
        match (code, len) {
            (0, 0) if remaining == 0 => break,
            (0, _) => return Err(PcapError::InvalidBlock("end of interface options")),
            (9, 1) => {
                let [resolution, ..] = required::<4>(reader)?;
                let base: f64 = if resolution & 0x80 == 0 { 10.0 } else { 2.0 };
                interface.tick_seconds = base.powi(-i32::from(resolution & 0x7f));
            }
            (14, 8) => interface.offset_seconds = order.i64(required(reader)?),
            (9 | 14, _) => return Err(PcapError::InvalidBlock("interface time option")),
            _ => discard(reader, u64::from(padded))?,
        }
        remaining -= padded;
    }
    Ok(interface)
}

pub enum Block {
    Metadata,
    UntimedPacket,
    TimedPacket(u32, Packet),
}

pub struct Reader<R> {
    input: R,
    order: Option<ByteOrder>,
    interfaces: Vec<Interface>,
}

impl<R: Read> Reader<R> {
    pub fn new(input: R) -> Self {
        Self {
            input,
            order: None,
            interfaces: Vec::new(),
        }
    }

    pub fn next_block(&mut self) -> Result<Option<Block>, PcapError> {
        let mut header = [0; 8];
        if !read_full(&mut self.input, &mut header)? {
            return Ok(None);
        }
        let new_section = header[..4] == SECTION_HEADER;
        let order = if new_section {
            match required::<4>(&mut self.input)? {
                [0x1a, 0x2b, 0x3c, 0x4d] => ByteOrder(true),
                [0x4d, 0x3c, 0x2b, 0x1a] => ByteOrder(false),
                _ => return Err(PcapError::InvalidBlock("section byte order")),
            }
        } else {
            self.order
                .ok_or(PcapError::InvalidBlock("section header"))?
        };
        let length = order.u32(&header[4..]);
        if length < 12 || length % 4 != 0 || (new_section && length < 28) {
            return Err(PcapError::InvalidBlock("block length"));
        }
        let body = length - 12;
        let block = match order.u32(&header) {
            0x0a0d0d0a => {
                let fields = required::<12>(&mut self.input)?;
                if order.u16(&fields) != 1 {
                    return Err(PcapError::InvalidBlock("section major version"));
                }
                discard(&mut self.input, u64::from(body - 16))?;
                self.order = Some(order);
                self.interfaces.clear();
                Block::Metadata
            }
            1 => {
                if self.interfaces.len() == MAX_INTERFACES {
                    return Err(PcapError::InvalidBlock("interface limit"));
                }
                self.interfaces
                    .push(read_interface(&mut self.input, order, body)?);
                Block::Metadata
            }
            2 | 6 => self.timed_packet(order, body, order.u32(&header) == 6)?,
            3 => self.simple_packet(order, body)?,
            _ => {
                discard(&mut self.input, u64::from(body))?;
                Block::Metadata
            }
        };
        if order.u32(&required::<4>(&mut self.input)?) != length {
            return Err(PcapError::InvalidBlock("trailing block length"));
        }
        Ok(Some(block))
    }

    fn timed_packet(
        &mut self,
        order: ByteOrder,
        body: u32,
        enhanced: bool,
    ) -> Result<Block, PcapError> {
        if body < 20 {
            return Err(PcapError::InvalidBlock("packet header"));
        }
        let fields = required::<20>(&mut self.input)?;
        let id = if enhanced {
            order.u32(&fields)
        } else {
            u32::from(order.u16(&fields))
        };
        let interface = self
            .interfaces
            .get(id as usize)
            .ok_or(PcapError::InvalidBlock("packet interface"))?;
        let ticks = (u64::from(order.u32(&fields[4..])) << 32) | u64::from(order.u32(&fields[8..]));
        let captured = order.u32(&fields[12..]);
        if captured > MAX_PACKET_LEN {
            return Err(PcapError::PacketTooLarge(captured));
        }
        let padding = captured.next_multiple_of(4) - captured;
        if captured + padding > body - 20 || captured > order.u32(&fields[16..]) {
            return Err(PcapError::InvalidBlock("packet length"));
        }
        let mut data = vec![0; captured as usize];
        if captured > 0 && !read_full(&mut self.input, &mut data)? {
            return Err(PcapError::Truncated);
        }
        discard(&mut self.input, u64::from(body - 20 - captured))?;
        let timestamp = ticks as f64 * interface.tick_seconds + interface.offset_seconds as f64;
        Ok(Block::TimedPacket(
            interface.link_type,
            Packet { timestamp, data },
        ))
    }

    fn simple_packet(&mut self, order: ByteOrder, body: u32) -> Result<Block, PcapError> {
        let interface = self
            .interfaces
            .first()
            .ok_or(PcapError::InvalidBlock("packet interface"))?;
        if body < 4 {
            return Err(PcapError::InvalidBlock("simple packet header"));
        }
        let original = order.u32(&required::<4>(&mut self.input)?);
        let captured = if interface.snap_len == 0 {
            original
        } else {
            original.min(interface.snap_len)
        };
        if captured > MAX_PACKET_LEN {
            return Err(PcapError::PacketTooLarge(captured));
        }
        if captured.next_multiple_of(4) != body - 4 {
            return Err(PcapError::InvalidBlock("simple packet length"));
        }
        discard(&mut self.input, u64::from(body - 4))?;
        Ok(Block::UntimedPacket)
    }
}
