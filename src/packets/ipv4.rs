use std::net::Ipv4Addr;

use pnet::packet::ip::IpNextHeaderProtocol;
use pnet::packet::ipv4::{
    Ipv4OptionNumber, Ipv4OptionNumbers, Ipv4OptionPacket, Ipv4Packet, MutableIpv4OptionPacket,
    MutableIpv4Packet, checksum,
};
use pnet::packet::{Packet, PacketSize};
use pyo3::PyResult;

use crate::packets::build::{
    AddressInput, Build, Draft, Item, ItemsInput, PayloadInput, UInt, WORD, WORDS_LIMIT,
    finish_option,
};
use crate::packets::declare::Items;

packet! {
    /// An IPv4 packet.
    IPv4(Ipv4Packet, MutableIpv4Packet) {
        /// IP version, 4 in a valid packet and by default.
        version(omitted): u8 = |p| p.get_version(),
            UInt<u8, 4> => |p, v| p.set_version(v);
        /// Header size in units of 4 bytes, including the options.
        header_length(omitted): u8 = |p| p.get_header_length(),
            Option<UInt<u8, 4>> => |p, v| p.set_header_length(v);
        /// Differentiated services code point.
        dscp(omitted): u8 = |p| p.get_dscp(),
            UInt<u8, 6> => |p, v| p.set_dscp(v);
        /// Explicit congestion notification.
        ecn(omitted): u8 = |p| p.get_ecn(),
            UInt<u8, 2> => |p, v| p.set_ecn(v);
        /// Size of the header and payload in bytes.
        total_length(omitted): u16 = |p| p.get_total_length(),
            Option<UInt<u16, 16>> => |p, v| p.set_total_length(v);
        /// Shared by all fragments of one packet.
        identification(omitted): u16 = |p| p.get_identification(),
            UInt<u16, 16> => |p, v| p.set_identification(v);
        /// Fragmentation flags. Compare with `IPv4Flags`.
        flags(omitted): u8 = |p| p.get_flags(),
            UInt<u8, 3> => |p, v| p.set_flags(v);
        /// Position of this fragment in units of 8 bytes.
        fragment_offset(omitted): u16 = |p| p.get_fragment_offset(),
            UInt<u16, 13> => |p, v| p.set_fragment_offset(v);
        /// Time to live, 64 by default.
        ttl(omitted): u8 = |p| p.get_ttl(),
            UInt<u8, 8> => |p, v| p.set_ttl(v);
        /// Protocol of the payload. Compare with `IPProtocol`.
        next_level_protocol: u8 = |p| p.get_next_level_protocol().0,
            UInt<u8, 8> => |p, v| p.set_next_level_protocol(IpNextHeaderProtocol(v));
        /// Header checksum as it is in the packet.
        checksum(omitted): u16 = |p| p.get_checksum(),
            Option<UInt<u16, 16>> => |p, v| p.set_checksum(v);
        /// Address of the sender.
        source: Ipv4Addr = |p| p.get_source(),
            AddressInput<Ipv4Addr> => |p, v| p.set_source(v);
        /// Address of the receiver.
        destination: Ipv4Addr = |p| p.get_destination(),
            AddressInput<Ipv4Addr> => |p, v| p.set_destination(v);
        /// Header options, in order. Building pads them to 4 bytes with zeros.
        options(omitted): Items<IPv4Option> = |p| Items(
            p.get_options_iter().map(|option| IPv4Option::own(&option)).collect(),
        ),
            ItemsInput<IPv4Option> => |p, v| p.put_extension(v.bytes);
        /// The bytes after the header, up to `total_length`.
        payload(omitted): Vec<u8> = |p| {
            let payload = p.payload();
            payload[..IPv4::payload_size(p.packet(), || payload.len())].to_vec()
        },
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for IPv4 {
    type Header = MutableIpv4Packet<'static>;

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.set_version(4);
        draft.set_ttl(64);
        draft.compute("header_length");
        draft.compute("total_length");
        draft.compute("checksum");
    }

    fn extension_size(data: &[u8]) -> usize {
        Ipv4Packet::new(data).map_or(0, |p| {
            (usize::from(p.get_header_length()) * WORD).saturating_sub(Self::header_size())
        })
    }

    /// pnet subtracts a header length below the minimum as it is, and so
    /// counts bytes beyond the total length.
    fn payload_size(data: &[u8], found: impl FnOnce() -> usize) -> usize {
        let header = Ipv4Packet::minimum_packet_size() + Self::extension_size(data);
        let total = Ipv4Packet::new(data).map_or(0, |p| p.get_total_length().into());
        found().min(usize::saturating_sub(total, header))
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        draft.check_size("payload", u16::MAX.into())?;
        if draft.computes("header_length") {
            let words = draft.header_words("header_length")?;
            draft.set_header_length(words);
        }
        if draft.computes("total_length") {
            let size = draft.fit("total_length", draft.size())?;
            draft.set_total_length(size);
        }
        let mut data = draft.join();
        if draft.computes("checksum") {
            let mut packet = MutableIpv4Packet::new(&mut data).expect("the header is complete");
            let sum = checksum(&packet.to_immutable());
            packet.set_checksum(sum);
        }
        Ok(data)
    }
}

packet! {
    /// One option of an IPv4 header.
    IPv4Option(Ipv4OptionPacket, MutableIpv4OptionPacket) {
        /// Whether routers copy the option to every fragment.
        copied(omitted): bool = |p| p.get_copied() == 1,
            bool => |p, v| p.set_copied(v.into());
        /// Option class: 0 for control, 2 for debugging and measurement.
        class_(omitted): u8 = |p| p.get_class(),
            UInt<u8, 2> => |p, v| p.set_class(v);
        /// Kind of option. Compare with `IPv4OptionNumber`.
        number: u8 = |p| p.get_number().0,
            UInt<u8, 5> => |p, v| {
                if one_byte(p.get_number()) {
                    p.compute("length");
                }
                p.set_number(Ipv4OptionNumber(v));
            };
        /// Size of the option in bytes, or None for a 1-byte option.
        length(omitted): Option<u8> = |p| p.get_length().first().copied(),
            Option<UInt<u8, 8>> => |p, v| p.put_extension(vec![v]);
        /// The bytes after the length.
        data(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl IPv4Option {
    /// pnet's option views run to the end of the header. Keep one option only.
    fn own(option: &Ipv4OptionPacket<'_>) -> Self {
        let bytes = option.packet();
        Self {
            data: bytes[..option.packet_size().min(bytes.len())].into(),
            recipe: None,
        }
    }
}

impl Item for IPv4Option {
    const UNIT: usize = WORD;
    const LIMIT: usize = WORDS_LIMIT;

    fn data(&self) -> &[u8] {
        &self.data
    }
}

impl Build for IPv4Option {
    type Header = MutableIpv4OptionPacket<'static>;

    const PAYLOAD: &'static str = "data";

    fn extension_size(data: &[u8]) -> usize {
        Ipv4OptionPacket::new(data).map_or(0, |p| (!one_byte(p.get_number())).into())
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        let one_byte = one_byte(draft.get_number());
        finish_option(draft, one_byte)
    }
}

fn one_byte(number: Ipv4OptionNumber) -> bool {
    matches!(number, Ipv4OptionNumbers::EOL | Ipv4OptionNumbers::NOP)
}
