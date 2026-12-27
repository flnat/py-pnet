//! The headers that can stand between an IPv6 header and its payload.

use pnet::packet::Packet;
use pnet::packet::ip::IpNextHeaderProtocol;
use pnet::packet::ipv6::{
    ExtensionPacket, FragmentPacket, MutableExtensionPacket, MutableFragmentPacket,
    MutableRoutingPacket, RoutingPacket,
};
use pyo3::PyResult;

use crate::packets::build::{Build, Draft, Header, PayloadInput, UInt};

/// Extension headers count their size in units of 8 bytes, without the first.
const UNIT: usize = 8;

fn size(hdr_ext_len: u8) -> usize {
    (usize::from(hdr_ext_len) + 1) * UNIT
}

fn units<H: Header>(draft: &Draft<H>, field: &str) -> PyResult<u8> {
    u8::try_from(draft.header_len() / UNIT - 1).map_err(|_| draft.error(field, "is too large"))
}

/// What follows the header. pnet only gives access to the header itself.
fn after(packet: &[u8], header: usize) -> Vec<u8> {
    packet.get(header..).unwrap_or_default().to_vec()
}

packet! {
    /// Options of an IPv6 packet, for every router (`IPv6HopByHop`) or only for
    /// the destination (`IPv6Destination`).
    ///
    /// `IPv6HopByHop` and `IPv6Destination` are other names for this class. The
    /// field `next_header` of the header before tells them apart.
    IPv6Extension(ExtensionPacket, MutableExtensionPacket) {
        /// Protocol of the payload. Compare with `IPProtocol`.
        next_header: u8 = |p| p.get_next_header().0,
            UInt<u8, 8> => |p, v| p.set_next_header(IpNextHeaderProtocol(v));
        /// Size of the header in units of 8 bytes, without the first 8 bytes.
        hdr_ext_len(omitted): u8 = |p| p.get_hdr_ext_len(),
            Option<UInt<u8, 8>> => |p, v| p.set_hdr_ext_len(v);
        /// The bytes of the options. If `hdr_ext_len` is computed, building
        /// adds zeros until the header is a multiple of 8 bytes long.
        options(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_extension(v);
        /// The bytes after this header.
        payload(omitted): Vec<u8> = |p| after(p.packet(), size(p.get_hdr_ext_len())),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for IPv6Extension {
    type Header = MutableExtensionPacket<'static>;

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.compute("hdr_ext_len");
    }

    fn extension_size(data: &[u8]) -> usize {
        ExtensionPacket::new(data).map_or(0, |p| size(p.get_hdr_ext_len()) - Self::header_size())
    }

    fn payload_size(data: &[u8], _found: impl FnOnce() -> usize) -> usize {
        data.len()
            .saturating_sub(Self::header_size() + Self::extension_size(data))
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        if draft.computes("hdr_ext_len") {
            draft.pad_extension(UNIT);
            let units = units(draft, "options")?;
            draft.set_hdr_ext_len(units);
        }
        Ok(draft.join())
    }
}

packet! {
    /// The IPv6 routing header, a list of places to visit on the way.
    IPv6Routing(RoutingPacket, MutableRoutingPacket) {
        /// Protocol of the payload. Compare with `IPProtocol`.
        next_header: u8 = |p| p.get_next_header().0,
            UInt<u8, 8> => |p, v| p.set_next_header(IpNextHeaderProtocol(v));
        /// Size of the header in units of 8 bytes, without the first 8 bytes.
        hdr_ext_len(omitted): u8 = |p| p.get_hdr_ext_len(),
            Option<UInt<u8, 8>> => |p, v| p.set_hdr_ext_len(v);
        /// Kind of routing header, such as 4 for segment routing.
        routing_type: u8 = |p| p.get_routing_type(),
            UInt<u8, 8> => |p, v| p.set_routing_type(v);
        /// How many of the places are still ahead.
        segments_left(omitted): u8 = |p| p.get_segments_left(),
            UInt<u8, 8> => |p, v| p.set_segments_left(v);
        /// The rest of the header, which depends on `routing_type`. It has 4
        /// bytes or 8, 16, 24, ... more. By default, it is 4 zeros.
        data(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_extension(v);
        /// The bytes after this header.
        payload(omitted): Vec<u8> = |p| after(p.packet(), size(p.get_hdr_ext_len())),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for IPv6Routing {
    type Header = MutableRoutingPacket<'static>;

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.put_extension(vec![0; 4]);
        draft.compute("hdr_ext_len");
    }

    fn extension_size(data: &[u8]) -> usize {
        RoutingPacket::new(data).map_or(0, |p| size(p.get_hdr_ext_len()) - Self::header_size())
    }

    fn payload_size(data: &[u8], _found: impl FnOnce() -> usize) -> usize {
        data.len()
            .saturating_sub(Self::header_size() + Self::extension_size(data))
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        if draft.computes("hdr_ext_len") {
            // Unlike options, this data has no filler that receivers ignore.
            if draft.header_len() % UNIT != 0 {
                let problem = format!(
                    "has {} bytes, but the header must be a multiple of 8 bytes long: \
                     use 4 bytes, 12, 20 and so on",
                    draft.extension_len()
                );
                return Err(draft.error("data", &problem));
            }
            let units = units(draft, "data")?;
            draft.set_hdr_ext_len(units);
        }
        Ok(draft.join())
    }
}

/// Bits of the field that pnet calls `fragment_offset_with_flags`.
const OFFSET_SHIFT: u16 = 3;
const RESERVED: u16 = 0b110;
const RESERVED_SHIFT: u16 = 1;
const MORE_FRAGMENTS: u16 = 0b1;

fn set_bits(packet: &mut MutableFragmentPacket<'_>, mask: u16, bits: u16) {
    let others = packet.get_fragment_offset_with_flags() & !mask;
    packet.set_fragment_offset_with_flags(others | bits);
}

packet! {
    /// The IPv6 fragment header, for one piece of a packet that was too large.
    IPv6Fragment(FragmentPacket, MutableFragmentPacket) {
        /// Protocol of the whole packet. Compare with `IPProtocol`.
        next_header: u8 = |p| p.get_next_header().0,
            UInt<u8, 8> => |p, v| p.set_next_header(IpNextHeaderProtocol(v));
        /// Reserved bits after `next_header`, zero by default.
        reserved(omitted): u8 = |p| p.get_reserved(),
            UInt<u8, 8> => |p, v| p.set_reserved(v);
        /// Position of the piece in the whole packet, in units of 8 bytes.
        fragment_offset(omitted): u16 = |p| p.get_fragment_offset_with_flags() >> OFFSET_SHIFT,
            UInt<u16, 13> => |p, v| set_bits(p, !0 << OFFSET_SHIFT, v << OFFSET_SHIFT);
        /// Reserved bits before `more_fragments`, zero by default.
        reserved2(omitted): u8 = |p| {
                ((p.get_fragment_offset_with_flags() & RESERVED) >> RESERVED_SHIFT) as u8
            },
            UInt<u8, 2> => |p, v| set_bits(p, RESERVED, u16::from(v) << RESERVED_SHIFT);
        /// False for the last piece.
        more_fragments(omitted): bool = |p| {
                p.get_fragment_offset_with_flags() & MORE_FRAGMENTS != 0
            },
            bool => |p, v| set_bits(p, MORE_FRAGMENTS, v.into());
        /// Number that all pieces of one packet share.
        id(omitted): u32 = |p| p.get_id(),
            UInt<u32, 32> => |p, v| p.set_id(v);
        /// The bytes after this header. Only the piece with offset 0 has the
        /// start of the next header.
        payload(omitted): Vec<u8> = |p| after(p.packet(), IPv6Fragment::header_size()),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for IPv6Fragment {
    type Header = MutableFragmentPacket<'static>;

    fn payload_size(data: &[u8], _found: impl FnOnce() -> usize) -> usize {
        data.len() - Self::header_size()
    }
}
