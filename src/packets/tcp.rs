use pnet::packet::tcp::{
    MutableTcpOptionPacket, MutableTcpPacket, TcpOptionNumber, TcpOptionNumbers, TcpOptionPacket,
    TcpPacket, ipv4_checksum, ipv6_checksum,
};
use pnet::packet::{Packet, PacketSize};
use pyo3::PyResult;

use crate::packets::build::{
    Build, Draft, Item, ItemsInput, Length, PayloadInput, UInt, WORD, WORDS_LIMIT, finish_option,
    option_size,
};
use crate::packets::declare::Items;

packet! {
    /// A TCP segment.
    ///
    /// The checksum covers the IP addresses, so building leaves it at zero.
    /// Call `with_checksum` to fill it in.
    TCP(TcpPacket, MutableTcpPacket, with_checksum) {
        /// Port of the sender.
        source: u16 = |p| p.get_source(),
            UInt<u16, 16> => |p, v| p.set_source(v);
        /// Port of the receiver.
        destination: u16 = |p| p.get_destination(),
            UInt<u16, 16> => |p, v| p.set_destination(v);
        /// Sequence number.
        sequence(omitted): u32 = |p| p.get_sequence(),
            UInt<u32, 32> => |p, v| p.set_sequence(v);
        /// Acknowledgement number.
        acknowledgement(omitted): u32 = |p| p.get_acknowledgement(),
            UInt<u32, 32> => |p, v| p.set_acknowledgement(v);
        /// Header size in units of 4 bytes, including the options.
        data_offset(omitted): u8 = |p| p.get_data_offset(),
            Option<UInt<u8, 4>> => |p, v| p.set_data_offset(v);
        /// Reserved bits.
        reserved(omitted): u8 = |p| p.get_reserved(),
            UInt<u8, 4> => |p, v| p.set_reserved(v);
        /// Control flags. Compare with `TCPFlags`.
        flags(omitted): u8 = |p| p.get_flags(),
            UInt<u8, 8> => |p, v| p.set_flags(v);
        /// Receive window.
        window(omitted): u16 = |p| p.get_window(),
            UInt<u16, 16> => |p, v| p.set_window(v);
        /// Checksum as it is in the segment.
        checksum(omitted): u16 = |p| p.get_checksum(),
            Option<UInt<u16, 16>> => |p, v| p.set_checksum(v);
        /// Urgent pointer.
        urgent_ptr(omitted): u16 = |p| p.get_urgent_ptr(),
            UInt<u16, 16> => |p, v| p.set_urgent_ptr(v);
        /// Header options, in order. Building pads them to 4 bytes with zeros.
        options(omitted): Items<TCPOption> = |p| Items(
            p.get_options_iter().map(|option| TCPOption::own(&option)).collect(),
        ),
            ItemsInput<TCPOption> => |p, v| p.put_options(v);
        /// The bytes after the header.
        payload(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for TCP {
    type Header = MutableTcpPacket<'static>;

    const HEADER_LENGTH: Option<(&'static str, &'static str)> = Some(("options", "data_offset"));
    const UNIT: usize = WORD;

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.compute("data_offset");
        draft.compute("checksum");
    }

    fn extension_size(data: &[u8]) -> usize {
        TcpPacket::new(data).map_or(0, |p| {
            (usize::from(p.get_data_offset()) * WORD).saturating_sub(Self::header_size())
        })
    }

    fn accepts_extension(size: usize) -> bool {
        size <= WORDS_LIMIT && size % WORD == 0
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        draft.check_size("payload", u16::MAX.into())?;
        if draft.computes("data_offset") {
            let words = draft.header_words("data_offset")?;
            draft.set_data_offset(words);
        }
        let mut data = draft.join();
        if draft.computes("checksum") {
            let mut packet = MutableTcpPacket::new(&mut data).expect("the header is complete");
            let segment = packet.to_immutable();
            let sum = draft.checksum_over_addresses(
                |source, destination| ipv4_checksum(&segment, source, destination),
                |source, destination| ipv6_checksum(&segment, source, destination),
            )?;
            packet.set_checksum(sum.unwrap_or(0));
        }
        Ok(data)
    }
}

packet! {
    /// One option of a TCP header.
    TCPOption(TcpOptionPacket, MutableTcpOptionPacket) {
        /// Kind of option. Compare with `TCPOptionNumber`.
        number: u8 = |p| p.get_number().0,
            UInt<u8, 8> => |p, v| {
                if one_byte(p.get_number()) {
                    p.compute("length");
                }
                p.set_number(TcpOptionNumber(v));
            };
        /// Size of the option in bytes, or None for a 1-byte option.
        length(omitted): Option<u8> = |p| p.get_length().first().copied(),
            Option<UInt<u8, 8>> => |p, v| p.put_extension(vec![v]);
        /// The bytes after the length.
        data(omitted): Vec<u8> = |p| TCPOption::body(p.packet()).to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl TCPOption {
    /// pnet's option views run to the end of the header. Keep one option only.
    fn own(option: &TcpOptionPacket<'_>) -> Self {
        let bytes = option.packet();
        Self {
            data: bytes[..option.packet_size().min(bytes.len())].into(),
            recipe: None,
        }
    }
}

impl Item for TCPOption {
    const UNIT: usize = WORD;
    const LIMIT: usize = WORDS_LIMIT;

    fn data(&self) -> &[u8] {
        &self.data
    }
}

impl Build for TCPOption {
    type Header = MutableTcpOptionPacket<'static>;

    const PAYLOAD: &'static str = "data";
    const LENGTH: Option<Length> = Some(Length::WithHeader("length"));
    const IN_LIST: bool = true;

    fn extension_size(data: &[u8]) -> usize {
        TcpOptionPacket::new(data).map_or(0, |p| (!one_byte(p.get_number())).into())
    }

    fn stated_size(data: &[u8]) -> Option<usize> {
        option_size(Self::whole_header(data), data)
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        let one_byte = one_byte(draft.get_number());
        finish_option(draft, one_byte)
    }
}

fn one_byte(number: TcpOptionNumber) -> bool {
    matches!(number, TcpOptionNumbers::EOL | TcpOptionNumbers::NOP)
}
