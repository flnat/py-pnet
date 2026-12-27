use pnet::packet::Packet;
use pnet::packet::gre::{GrePacket, MutableGrePacket};
use pnet::packet::util::checksum;
use pyo3::PyResult;

use crate::packets::build::{Build, Draft, Header, Maybe, PayloadInput, UInt};

/// The optional parts in the order of the header. Each one has 4 bytes.
#[derive(Clone, Copy)]
enum Part {
    /// The checksum and the offset, 2 bytes each.
    Checksum,
    Key,
    Sequence,
}

const PART_SIZE: usize = 4;

impl Part {
    const ALL: [Self; 3] = [Self::Checksum, Self::Key, Self::Sequence];

    /// The bits in the first byte of the header, any of which adds the part.
    fn bits(self) -> u8 {
        match self {
            // A source route comes with a checksum, whether it is valid or not.
            Self::Checksum => 0b1100_0000,
            Self::Key => 0b0010_0000,
            Self::Sequence => 0b0001_0000,
        }
    }

    fn flag(self) -> &'static str {
        match self {
            Self::Checksum => "checksum_present",
            Self::Key => "key_present",
            Self::Sequence => "sequence_present",
        }
    }

    /// Where the part starts after the fixed header, if there is one.
    fn position(self, flags: u8) -> Option<usize> {
        let before = Self::ALL[..self as usize]
            .iter()
            .filter(|part| flags & part.bits() != 0);
        (flags & self.bits() != 0).then(|| before.count() * PART_SIZE)
    }

    /// Panics if the packet was cut off before the end of the part.
    fn read(self, packet: &[u8]) -> Option<[u8; PART_SIZE]> {
        let start = GRE::header_size() + self.position(packet[0])?;
        Some(
            packet[start..start + PART_SIZE]
                .try_into()
                .expect("4 bytes"),
        )
    }
}

type GREDraft = Draft<MutableGrePacket<'static>>;

fn flags(draft: &GREDraft) -> u8 {
    Header::bytes(&**draft)[0]
}

/// Adds, changes or removes a part, together with the bit that announces it.
/// A checksum that is new in the packet is computed, unless it was passed.
fn put(draft: &mut GREDraft, field: &'static str, part: Part, value: Option<[u8; PART_SIZE]>) {
    if draft.get_routing_present() == 1 {
        return draft.refuse(field, SOURCE_ROUTE);
    }
    let mut parts = draft.extension().to_vec();
    if let Some(start) = part.position(flags(draft)) {
        // The packet may have been cut off before or inside the part.
        let end = parts.len().min(start + PART_SIZE);
        parts.drain(start.min(end)..end);
    } else if matches!(part, Part::Checksum) && !draft.passed("checksum") {
        draft.compute("checksum");
    }
    let present = value.is_some().into();
    match part {
        Part::Checksum => draft.set_checksum_present(present),
        Part::Key => draft.set_key_present(present),
        Part::Sequence => draft.set_sequence_present(present),
    }
    if let (Some(value), Some(start)) = (value, part.position(flags(draft))) {
        if start > parts.len() {
            return draft.refuse(field, CUT_OFF);
        }
        parts.splice(start..start, value);
    }
    draft.put_extension(parts);
}

/// Handles `key_present` and the like.
fn put_flag(draft: &mut GREDraft, part: Part, present: bool) {
    if draft.get_routing_present() == 1 {
        draft.refuse(part.flag(), SOURCE_ROUTE);
    } else if present != part.position(flags(draft)).is_some() {
        put(draft, part.flag(), part, present.then_some([0; PART_SIZE]));
    }
}

/// Handles the value of a part, which must not contradict its flag.
fn put_value(
    draft: &mut GREDraft,
    field: &'static str,
    part: Part,
    value: Option<[u8; PART_SIZE]>,
) {
    let present = part.position(flags(draft)).is_some();
    if draft.passed(part.flag()) && present != value.is_some() {
        return draft.refuse(field, &format!("contradicts {}", part.flag()));
    }
    put(draft, field, part, value);
}

/// Handles `checksum` and `offset`, which share a part.
fn put_half(draft: &mut GREDraft, field: &'static str, start: usize, value: u16) {
    let mut part = [0; PART_SIZE];
    if Part::Checksum.position(flags(draft)).is_some() {
        let old = draft.extension();
        let size = old.len().min(PART_SIZE);
        // An offset does not make up for a missing checksum.
        if size < start {
            return draft.refuse(field, CUT_OFF);
        }
        part[..size].copy_from_slice(&old[..size]);
    }
    part[start..start + 2].copy_from_slice(&value.to_be_bytes());
    put_value(draft, field, Part::Checksum, Some(part));
}

const CUT_OFF: &str = "cannot be set, because the header is cut off";
const SOURCE_ROUTE: &str = "cannot be set, because source routes are not supported";

packet! {
    /// A GRE header, which puts packets of one protocol into another. It
    /// follows an IP header with the protocol `GRE`.
    ///
    /// `checksum`, `offset`, `key` and `sequence` are None if the packet does
    /// not have them. Pass a key or a sequence number to add it, and None to
    /// remove it. Pass `checksum_present=True` to add a computed checksum.
    ///
    /// Source routes (RFC 1701) are not supported: reading `payload` raises a
    /// `PacketError` if `routing_present` is True. Version 1, which PPTP uses
    /// (RFC 2637), is not decoded: `payload` starts with the acknowledgement
    /// number if there is one.
    GRE(GrePacket, MutableGrePacket) {
        /// Whether there is a checksum.
        checksum_present(omitted): bool = |p| p.get_checksum_present() == 1,
            bool => |p, v| put_flag(p, Part::Checksum, v);
        /// Whether there is a source route. Building does not support it.
        routing_present(omitted): bool = |p| p.get_routing_present() == 1,
            bool => |p, v| {
                if v || p.get_routing_present() == 1 {
                    p.refuse("routing_present", SOURCE_ROUTE);
                }
            };
        /// Whether there is a key.
        key_present(omitted): bool = |p| p.get_key_present() == 1,
            bool => |p, v| put_flag(p, Part::Key, v);
        /// Whether there is a sequence number.
        sequence_present(omitted): bool = |p| p.get_sequence_present() == 1,
            bool => |p, v| put_flag(p, Part::Sequence, v);
        /// Whether routers must follow the source route exactly.
        strict_source_route(omitted): bool = |p| p.get_strict_source_route() == 1,
            bool => |p, v| p.set_strict_source_route(v.into());
        /// How many more GRE headers may be added, 0 by default.
        recursion_control(omitted): u8 = |p| p.get_recursion_control(),
            UInt<u8, 3> => |p, v| p.set_recursion_control(v);
        /// Reserved bits before the version, zero by default.
        zero_flags(omitted): u8 = |p| p.get_zero_flags(),
            UInt<u8, 5> => |p, v| p.set_zero_flags(v);
        /// 0 for GRE, 1 for PPTP.
        version(omitted): u8 = |p| p.get_version(),
            UInt<u8, 3> => |p, v| p.set_version(v);
        /// Protocol of the payload. Compare with `EtherType`.
        protocol_type: u16 = |p| p.get_protocol_type(),
            UInt<u16, 16> => |p, v| p.set_protocol_type(v);
        /// Checksum of the header and the payload as it is in the packet.
        /// Passing None adds a computed one.
        checksum(omitted): Option<u16> = |p| {
                Part::Checksum.read(p.packet()).map(|[a, b, _, _]| u16::from_be_bytes([a, b]))
            },
            Option<UInt<u16, 16>> => |p, v| put_half(p, "checksum", 0, v);
        /// The 2 bytes after the checksum, zero by default.
        offset(omitted): Option<u16> = |p| {
                Part::Checksum.read(p.packet()).map(|[_, _, a, b]| u16::from_be_bytes([a, b]))
            },
            UInt<u16, 16> => |p, v| put_half(p, "offset", 2, v);
        /// Number of the tunnel or the customer.
        key(omitted): Option<u32> = |p| Part::Key.read(p.packet()).map(u32::from_be_bytes),
            Maybe<UInt<u32, 32>> => |p, v| {
                put_value(p, "key", Part::Key, v.map(u32::to_be_bytes));
            };
        /// Position of the packet in its stream.
        sequence(omitted): Option<u32> = |p| {
                Part::Sequence.read(p.packet()).map(u32::from_be_bytes)
            },
            Maybe<UInt<u32, 32>> => |p, v| {
                put_value(p, "sequence", Part::Sequence, v.map(u32::to_be_bytes));
            };
        /// The packet inside the tunnel.
        payload(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| {
                if p.get_routing_present() == 1 {
                    return p.refuse("payload", SOURCE_ROUTE);
                }
                p.put_payload(v);
            };
    }
}

impl Build for GRE {
    type Header = MutableGrePacket<'static>;

    fn defaults(draft: &mut GREDraft) {
        draft.compute("checksum");
    }

    fn extension_size(data: &[u8]) -> usize {
        let parts = Part::ALL.iter().filter(|part| data[0] & part.bits() != 0);
        parts.count() * PART_SIZE
    }

    /// pnet panics if there is a source route.
    fn payload_size(data: &[u8], _found: impl FnOnce() -> usize) -> usize {
        data.len()
            .saturating_sub(Self::header_size() + Self::extension_size(data))
    }

    fn finish(draft: &mut GREDraft) -> PyResult<Vec<u8>> {
        if draft.requested("checksum") {
            if draft.passed("checksum_present") && draft.get_checksum_present() == 0 {
                return Err(draft.error("checksum", "contradicts checksum_present"));
            }
            put_flag(draft, Part::Checksum, true);
            draft.accepted()?;
        }
        let mut data = draft.join();
        if draft.get_checksum_present() == 1 && draft.computes("checksum") {
            if draft.extension_len() < PART_SIZE {
                return Err(draft.error("checksum", CUT_OFF));
            }
            let start = Self::header_size();
            let sum = checksum(&data, start / 2);
            data[start..start + 2].copy_from_slice(&sum.to_be_bytes());
        }
        Ok(data)
    }
}
