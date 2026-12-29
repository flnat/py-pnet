//! The format of `.pcapng` files: sections with blocks, which hold interfaces, packets
//! and other things that py-pnet skips.
//!
//! https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-06.txt

use std::mem;

use pyo3::exceptions::{PyEOFError, PyMemoryError};
use pyo3::prelude::*;

use super::format::{check_size, damaged, ends_inside_packet};
use super::order::ByteOrder::{self, Big, Little};
use super::packet::CapturedPacket;
use super::source::{Failure, Source};
use crate::support::errors::packet_error;

/// The type of the block that starts a section. It reads the same in both byte orders.
const SECTION: u32 = 0x0A0D_0D0A;
const INTERFACE: u32 = 1;
/// Not written any more. It differs from `PACKET` only in the number of the interface.
const OLD_PACKET: u32 = 2;
const SIMPLE_PACKET: u32 = 3;
const PACKET: u32 = 6;

const BYTE_ORDER: u32 = 0x1A2B_3C4D;

/// The size of the type and the length, which start each block.
const START: u32 = 8;
/// The size of the length, which each block has again at its end.
const END: u32 = 4;
/// The start of a section up to its version, which is the same in every version.
const SECTION_START: u32 = 16;
/// The same, and the length of the section, which versions 1.0 and 1.2 have.
const KNOWN_SECTION_START: u32 = 24;
const INTERFACE_START: u32 = 16;
const SIMPLE_PACKET_START: u32 = 12;
const PACKET_START: u32 = 28;

const LAST_OPTION: u16 = 0;
const RESOLUTION: u16 = 9;
const OFFSET: u16 = 14;

/// Where the reader is in the file, and what it knows about the section.
///
/// After an error of the file, reading goes on at the same place.
pub struct Blocks {
    order: ByteOrder,
    /// The version of the section, if py-pnet cannot read it.
    unknown: Option<(u16, u16)>,
    /// Whether py-pnet could read a section of the file.
    found: bool,
    interfaces: Vec<Interface>,
    /// The block that is not over yet.
    block: Option<Block>,
}

struct Block {
    /// How many bytes are left before the second length.
    left: u32,
    /// The size of the whole block.
    length: u32,
    /// What the block describes, if its options come next.
    interface: Option<Description>,
}

/// An interface whose options the reader has not finished.
struct Description {
    interface: Interface,
    /// Its number in the section.
    id: usize,
    has_resolution: bool,
    has_offset: bool,
}

struct Interface {
    link_type: u16,
    /// The most bytes that it kept of a packet, or 0.
    limit: u32,
    resolution: u8,
    /// Seconds to add to each time.
    offset: i64,
}

impl Interface {
    /// Nanoseconds since 1970, rounded down. No time and offset are too large for this.
    fn time_ns(&self, time: u64) -> i128 {
        let time = if self.resolution & 0x80 != 0 {
            (u128::from(time) * 1_000_000_000) >> (self.resolution & 0x7F)
        } else if self.resolution <= 9 {
            u128::from(time) * 10_u128.pow(9 - u32::from(self.resolution))
        } else {
            // A power above 64 bits is larger than any time.
            10_u64
                .checked_pow(u32::from(self.resolution) - 9)
                .map_or(0, |parts| time / parts)
                .into()
        };
        time as i128 + i128::from(self.offset) * 1_000_000_000
    }
}

impl Description {
    /// Reads one option, of the `left` bytes in the block. False after the last one.
    fn read_option(
        &mut self,
        py: Python<'_>,
        source: &mut Source,
        order: ByteOrder,
        left: &mut u32,
        number: u64,
    ) -> Result<bool, Failure> {
        // The lengths of blocks and options are multiples of 4.
        if *left == 0 {
            return Ok(false);
        }
        if !source.fill(py, 4)? {
            return Err(ends_inside_block(number));
        }
        let (code, size) = (order.u16(source.bytes(), 0), order.u16(source.bytes(), 2));
        if code == LAST_OPTION {
            return Ok(false);
        }
        let id = self.id;
        let end = 4 + u32::from(size).next_multiple_of(4);
        if end > *left {
            return Err(damaged(&format!(
                "option {code} of interface {id} has {size} bytes, but its block has only {}",
                *left - 4
            )));
        }
        if !source.fill(py, end as usize)? {
            return Err(ends_inside_block(number));
        }
        let value = &source.bytes()[4..];
        let has_it = match (code, size) {
            (RESOLUTION, 1) => {
                self.interface.resolution = value[0];
                Some(&mut self.has_resolution)
            }
            (OFFSET, 8) => {
                self.interface.offset = order.u64(value, 0) as i64;
                Some(&mut self.has_offset)
            }
            (RESOLUTION | OFFSET, _) => {
                return Err(damaged(&format!(
                    "option {code} of interface {id} is about time and cannot have {size} bytes"
                )));
            }
            _ => None,
        };
        // Nobody knows which one is right.
        if has_it.is_some_and(|has_it| mem::replace(has_it, true)) {
            return Err(damaged(&format!(
                "option {code} of interface {id} is about time and is there twice"
            )));
        }
        source.skip(end as usize);
        *left -= end;
        Ok(true)
    }
}

impl Blocks {
    /// Reads the start of the file. None if it has another format.
    pub fn read(py: Python<'_>, source: &mut Source) -> Result<Option<Self>, Failure> {
        source.fill(py, 4)?;
        let start = source.bytes();
        if !SECTION
            .to_be_bytes()
            .starts_with(&start[..start.len().min(4)])
        {
            return Ok(None);
        }
        let mut blocks = Self {
            order: Little,
            unknown: None,
            found: false,
            interfaces: Vec::new(),
            block: None,
        };
        if !blocks.start_section(py, source, 1)? {
            let error = PyEOFError::new_err("the file ends inside its header");
            return Err(Failure::Contents(error));
        }
        Ok(Some(blocks))
    }

    /// Reads up to the end of the next packet, which has this `number` in the file. None
    /// at the end.
    pub fn next<'py>(
        &mut self,
        py: Python<'py>,
        source: &mut Source,
        number: u64,
    ) -> Result<Option<CapturedPacket<'py>>, Failure> {
        loop {
            self.finish_block(py, source, number)?;
            if !source.fill(py, START as usize)? {
                return match source.bytes() {
                    [] => self.end().map(|()| None),
                    _ => Err(ends_inside_block(number)),
                };
            }
            let kind = self.order.u32(source.bytes(), 0);
            if kind == SECTION {
                if !self.start_section(py, source, number)? {
                    return Err(ends_inside_block(number));
                }
                continue;
            }
            let length = self.order.u32(source.bytes(), 4);
            // In another version, the types can have another meaning.
            let kind = self.unknown.map_or(Some(kind), |_| None);
            let start = match kind {
                Some(PACKET | OLD_PACKET) => PACKET_START,
                Some(SIMPLE_PACKET) => SIMPLE_PACKET_START,
                Some(INTERFACE) => INTERFACE_START,
                _ => START,
            };
            check_length(length, start, number)?;
            if let Some(kind @ (PACKET | OLD_PACKET | SIMPLE_PACKET)) = kind {
                let packet = self.read_packet(py, source, (kind, start, length), number)?;
                return Ok(Some(packet));
            }
            if !source.fill(py, start as usize)? {
                return Err(ends_inside_block(number));
            }
            let interface = (kind == Some(INTERFACE)).then(|| Description {
                interface: Interface {
                    link_type: self.order.u16(source.bytes(), 8),
                    limit: self.order.u32(source.bytes(), 12),
                    resolution: 6,
                    offset: 0,
                },
                id: self.interfaces.len(),
                has_resolution: false,
                has_offset: false,
            });
            source.skip(start as usize);
            self.block = Some(Block {
                left: length - start - END,
                length,
                interface,
            });
        }
    }

    /// False if the file ends before the version.
    fn start_section(
        &mut self,
        py: Python<'_>,
        source: &mut Source,
        number: u64,
    ) -> Result<bool, Failure> {
        if !source.fill(py, SECTION_START as usize)? {
            return Ok(false);
        }
        let bytes = source.bytes();
        self.order = match Little.u32(bytes, 8) {
            BYTE_ORDER => Little,
            other if other.swap_bytes() == BYTE_ORDER => Big,
            _ => {
                return Err(damaged(&format!(
                    "a section {} has no valid byte order",
                    place(number)
                )));
            }
        };
        // Both versions are the same.
        let version = (self.order.u16(bytes, 12), self.order.u16(bytes, 14));
        let (unknown, start) = match version {
            (1, 0 | 2) => (None, KNOWN_SECTION_START),
            _ => (Some(version), SECTION_START),
        };
        let length = self.order.u32(bytes, 4);
        check_length(length, start, number)?;
        self.unknown = unknown;
        self.found |= self.unknown.is_none();
        self.interfaces.clear();
        source.skip(SECTION_START as usize);
        self.block = Some(Block {
            left: length - SECTION_START - END,
            length,
            interface: None,
        });
        Ok(true)
    }

    /// Reads the packet of a block, which starts with its type, `start` other bytes in
    /// all and has this `length`. What follows the packet stays for `finish_block`.
    fn read_packet<'py>(
        &mut self,
        py: Python<'py>,
        source: &mut Source,
        (kind, start, length): (u32, u32, u32),
        number: u64,
    ) -> Result<CapturedPacket<'py>, Failure> {
        if !source.fill(py, start as usize)? {
            return Err(ends_inside_packet(number));
        }
        let at = |at| self.order.u32(source.bytes(), at);
        let id = match kind {
            SIMPLE_PACKET => 0,
            OLD_PACKET => self.order.u16(source.bytes(), 8).into(),
            _ => at(8),
        };
        let Some(interface) = self.interfaces.get(id as usize) else {
            return Err(damaged(&format!(
                "packet {number} is from interface {id}, but its section describes {} before it",
                self.interfaces.len()
            )));
        };
        let (time_ns, size, original_length) = if kind == SIMPLE_PACKET {
            let limit = match interface.limit {
                0 => u32::MAX,
                limit => limit,
            };
            (None, at(8).min(limit), at(8))
        } else {
            let time = u64::from(at(12)) << 32 | u64::from(at(16));
            (Some(interface.time_ns(time)), at(20), at(24))
        };
        check_size(size, number)?;
        let room = length - start - END;
        if size > room {
            return Err(damaged(&format!(
                "packet {number} has {size} bytes, but its block has only {room} for it"
            )));
        }
        let data = start as usize..(start + size) as usize;
        if !source.fill(py, data.end)? {
            return Err(ends_inside_packet(number));
        }
        let packet = CapturedPacket::new(
            py,
            &source.bytes()[data.clone()],
            time_ns,
            interface.link_type,
            original_length,
        )?;
        source.skip(data.end);
        self.block = Some(Block {
            left: room - size,
            length,
            interface: None,
        });
        Ok(packet)
    }

    /// Reads the options of an interface, and skips everything else up to the next block.
    fn finish_block(
        &mut self,
        py: Python<'_>,
        source: &mut Source,
        number: u64,
    ) -> Result<(), Failure> {
        let Some(block) = &mut self.block else {
            return Ok(());
        };
        if let Some(description) = &mut block.interface {
            while description.read_option(py, source, self.order, &mut block.left, number)? {}
            self.interfaces
                .try_reserve(1)
                .map_err(|error| PyMemoryError::new_err(error.to_string()))?;
            let description = block.interface.take();
            self.interfaces.extend(description.map(|it| it.interface));
        }
        if !source.discard(py, &mut block.left)? || !source.fill(py, END as usize)? {
            return Err(ends_inside_block(number));
        }
        let end = self.order.u32(source.bytes(), 0);
        if end != block.length {
            return Err(damaged(&format!(
                "a block {} starts with the length {} and ends with {end}",
                place(number),
                block.length
            )));
        }
        source.skip(END as usize);
        self.block = None;
        Ok(())
    }

    /// An empty result would look like a capture without packets.
    fn end(&self) -> Result<(), Failure> {
        match self.unknown {
            Some((major, minor)) if !self.found => Err(Failure::Contents(packet_error(format!(
                "the file has version {major}.{minor} of the format, \
                     py-pnet reads only 1.0 and 1.2"
            )))),
            _ => Ok(()),
        }
    }
}

/// `start` is what a block of this type has before its variable part.
fn check_length(length: u32, start: u32, number: u64) -> Result<(), Failure> {
    if length < start + END || length % 4 != 0 {
        return Err(damaged(&format!(
            "a block {} cannot have the length {length}",
            place(number)
        )));
    }
    Ok(())
}

fn ends_inside_block(number: u64) -> Failure {
    let message = format!("the file ends inside a block {}", place(number));
    Failure::Contents(PyEOFError::new_err(message))
}

/// Where a block is that comes before the packet with this `number`.
fn place(number: u64) -> String {
    match number {
        1 => "before the first packet".into(),
        _ => format!("after packet {}", number - 1),
    }
}
