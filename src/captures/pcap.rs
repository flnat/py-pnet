//! The format of `.pcap` files, version 2.4: a header, then a header and the bytes
//! of each packet.
//!
//! https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-09.txt

use pyo3::exceptions::PyEOFError;
use pyo3::prelude::*;

use super::format::{LARGEST, check_size, ends_inside_packet};
use super::order::ByteOrder::{self, Big, Little};
use super::packet::CapturedPacket;
use super::source::{Failure, Source};
use crate::support::errors::packet_error;

const FILE_HEADER: usize = 24;
const PACKET_HEADER: usize = 16;

/// The bits of the link type field that no program should set.
const RESERVED: u32 = 0x0BFF_0000;

const MICROSECONDS: u32 = 0xA1B2_C3D4;
const NANOSECONDS: u32 = 0xA1B2_3C4D;
/// How a file starts, with its byte order and the nanoseconds in its unit of time.
const VARIANTS: [([u8; 4], ByteOrder, i128); 4] = [
    (MICROSECONDS.to_le_bytes(), Little, 1_000),
    (MICROSECONDS.to_be_bytes(), Big, 1_000),
    (NANOSECONDS.to_le_bytes(), Little, 1),
    (NANOSECONDS.to_be_bytes(), Big, 1),
];

/// What the header of a file says about its packets.
pub struct Header {
    order: ByteOrder,
    /// Nanoseconds in the unit of the second part of a time.
    unit: i128,
    link_type: u16,
}

impl Header {
    /// None if the file has another format.
    pub fn read(py: Python<'_>, source: &mut Source) -> PyResult<Option<Self>> {
        let whole = source.fill(py, 4)?;
        let start = source.bytes();
        let Some((_, order, unit)) = VARIANTS
            .into_iter()
            .find(|(magic, ..)| magic.starts_with(&start[..start.len().min(4)]))
        else {
            return Ok(None);
        };
        if !whole || !source.fill(py, FILE_HEADER)? {
            return Err(PyEOFError::new_err(match source.bytes() {
                [] => "the file is empty",
                _ => "the file ends inside its header",
            }));
        }
        let header = source.bytes();
        let version = (order.u16(header, 4), order.u16(header, 6));
        if version != (2, 4) {
            return Err(packet_error(format!(
                "the file has version {}.{} of the format, py-pnet reads only 2.4",
                version.0, version.1
            )));
        }
        let link_type = order.u32(header, 20);
        if link_type & RESERVED != 0 {
            return Err(packet_error(format!(
                "the file is damaged or of an unknown kind: its link type is {link_type:#010x}"
            )));
        }
        source.skip(FILE_HEADER);
        Ok(Some(Self {
            order,
            unit,
            // The upper half can say that each frame ends with a checksum.
            link_type: link_type as u16,
        }))
    }

    /// Reads the next packet, which has this `number` in the file. None at the end.
    pub fn next<'py>(
        &self,
        py: Python<'py>,
        source: &mut Source,
        number: u64,
    ) -> Result<Option<CapturedPacket<'py>>, Failure> {
        if !source.fill(py, PACKET_HEADER)? {
            return match source.bytes() {
                [] => Ok(None),
                _ => Err(ends_inside_packet(number)),
            };
        }
        let [seconds, fraction, size, original_length] =
            [0, 4, 8, 12].map(|at| self.order.u32(source.bytes(), at));
        check_size(size, number)?;
        let end = PACKET_HEADER + size as usize;
        if !source.fill(py, end)? {
            return Err(ends_inside_packet(number));
        }
        let packet = CapturedPacket::new(
            py,
            &source.bytes()[PACKET_HEADER..end],
            Some(i128::from(seconds) * 1_000_000_000 + i128::from(fraction) * self.unit),
            self.link_type,
            original_length,
        )?;
        source.skip(end);
        Ok(Some(packet))
    }
}

/// The last time that the format can hold, in the year 2106.
pub const LAST_TIME: u64 = u32::MAX as u64 * 1_000_000_000 + 999_999_999;

/// The largest packet that libpcap reads. It cuts off or refuses a larger one.
pub fn largest_packet(link_type: u16) -> u32 {
    const D_BUS: u16 = 231;
    const USBPCAP: u16 = 249;
    const EBHSCR: u16 = 279;
    match link_type {
        D_BUS => LARGEST,
        USBPCAP => 1 << 20,
        EBHSCR => 8 << 20,
        _ => 262_144,
    }
}

/// The header of a new file, with times in nanoseconds.
pub fn file_header(link_type: u16) -> [u8; FILE_HEADER] {
    let mut header = [0; FILE_HEADER];
    header[..4].copy_from_slice(&NANOSECONDS.to_le_bytes());
    header[4..6].copy_from_slice(&2_u16.to_le_bytes());
    header[6..8].copy_from_slice(&4_u16.to_le_bytes());
    header[16..20].copy_from_slice(&largest_packet(link_type).to_le_bytes());
    header[20..22].copy_from_slice(&link_type.to_le_bytes());
    header
}

/// The header of a packet. `time_ns` is at most `LAST_TIME`.
pub fn packet_header(time_ns: u64, size: u32, original_length: u32) -> [u8; PACKET_HEADER] {
    let (seconds, fraction) = (time_ns / 1_000_000_000, time_ns % 1_000_000_000);
    let mut header = [0; PACKET_HEADER];
    for (at, number) in [seconds as u32, fraction as u32, size, original_length]
        .into_iter()
        .enumerate()
    {
        header[4 * at..][..4].copy_from_slice(&number.to_le_bytes());
    }
    header
}
