use std::net::Ipv4Addr;

use pnet::packet::ipv4::{Ipv4OptionPacket, Ipv4Packet};
use pnet::packet::{Packet, PacketSize};

use crate::packets::declare::Items;

packet! {
    /// An IPv4 packet.
    IPv4(Ipv4Packet) {
        /// IP version, 4 in a valid packet.
        version: u8 = |p| p.get_version();
        /// Header size in units of 4 bytes, including the options.
        header_length: u8 = |p| p.get_header_length();
        /// Differentiated services code point.
        dscp: u8 = |p| p.get_dscp();
        /// Explicit congestion notification.
        ecn: u8 = |p| p.get_ecn();
        /// Size of the header and payload in bytes.
        total_length: u16 = |p| p.get_total_length();
        /// Shared by all fragments of one packet.
        identification: u16 = |p| p.get_identification();
        /// Fragmentation flags. Compare with `IPv4Flags`.
        flags: u8 = |p| p.get_flags();
        /// Position of this fragment in units of 8 bytes.
        fragment_offset: u16 = |p| p.get_fragment_offset();
        /// Time to live.
        ttl: u8 = |p| p.get_ttl();
        /// Protocol of the payload. Compare with `IPProtocol`.
        next_level_protocol: u8 = |p| p.get_next_level_protocol().0;
        /// Header checksum as it is in the packet.
        checksum: u16 = |p| p.get_checksum();
        /// Address of the sender.
        source: Ipv4Addr = |p| p.get_source();
        /// Address of the receiver.
        destination: Ipv4Addr = |p| p.get_destination();
        /// Header options, in order.
        options: Items<IPv4Option> = |p| Items(
            p.get_options_iter()
                .map(|option| IPv4Option { data: own_bytes(&option) })
                .collect(),
        );
        /// The bytes after the header, up to `total_length`.
        payload: Vec<u8> = |p| p.payload().to_vec();
    }
}

packet! {
    /// One option of an IPv4 header.
    IPv4Option(Ipv4OptionPacket) {
        /// Whether routers copy the option to every fragment.
        copied: bool = |p| p.get_copied() == 1;
        /// Option class: 0 for control, 2 for debugging and measurement.
        class_: u8 = |p| p.get_class();
        /// Kind of option. Compare with `IPv4OptionNumber`.
        number: u8 = |p| p.get_number().0;
        /// Size of the option in bytes, or None for a 1-byte option.
        length: Option<u8> = |p| p.get_length().first().copied();
        /// The bytes after the length.
        data: Vec<u8> = |p| p.payload().to_vec();
    }
}

/// pnet's option views run to the end of the header. Keep one option only.
fn own_bytes(option: &Ipv4OptionPacket<'_>) -> Box<[u8]> {
    let bytes = option.packet();
    bytes[..option.packet_size().min(bytes.len())].into()
}
