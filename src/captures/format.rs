//! What both formats have in common.

use pyo3::exceptions::PyEOFError;
use pyo3::prelude::*;

use super::packet::CapturedPacket;
use super::source::{Failure, Source};
use super::{pcap, pcapng};
use crate::support::errors::packet_error;

/// The largest packet that libpcap allows for any link type.
pub const LARGEST: u32 = 128 << 20;

const GZIP: [u8; 2] = [0x1F, 0x8B];

/// What the start of a file says about the rest.
pub enum Format {
    Pcap(pcap::Header),
    Pcapng(pcapng::Blocks),
}

impl Format {
    pub fn read(py: Python<'_>, source: &mut Source) -> Result<Self, Failure> {
        if let Some(header) = pcap::Header::read(py, source)? {
            return Ok(Self::Pcap(header));
        }
        if let Some(blocks) = pcapng::Blocks::read(py, source)? {
            return Ok(Self::Pcapng(blocks));
        }
        Err(Failure::Contents(not_a_capture(source.bytes())))
    }

    /// Reads the next packet, which has this `number` in the file. None at the end.
    pub fn next<'py>(
        &mut self,
        py: Python<'py>,
        source: &mut Source,
        number: u64,
    ) -> Result<Option<CapturedPacket<'py>>, Failure> {
        match self {
            Self::Pcap(header) => header.next(py, source, number),
            Self::Pcapng(blocks) => blocks.next(py, source, number),
        }
    }
}

pub fn ends_inside_packet(number: u64) -> Failure {
    let message = format!("the file ends inside packet {number}");
    Failure::Contents(PyEOFError::new_err(message))
}

pub fn damaged(what: &str) -> Failure {
    Failure::Contents(packet_error(format!("the file is damaged: {what}")))
}

/// Refuses a size that no program writes, before anything waits for so many bytes.
pub fn check_size(size: u32, number: u64) -> Result<(), Failure> {
    if size > LARGEST {
        return Err(damaged(&format!(
            "packet {number} has {size} bytes, the limit is {LARGEST}"
        )));
    }
    Ok(())
}

fn not_a_capture(start: &[u8]) -> PyErr {
    if start.starts_with(&GZIP) {
        return packet_error(
            "the file is compressed. Open it with gzip.open and pass the result".into(),
        );
    }
    let start: Vec<_> = start
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    packet_error(format!(
        "this is not a .pcap or .pcapng file, because it starts with the bytes {}",
        start.join(" ")
    ))
}
