use pnet::packet::tcp::{TcpOptionPacket, TcpPacket};
use pnet::packet::{Packet, PacketSize};

use crate::packets::declare::Items;

packet! {
    /// A TCP segment.
    TCP(TcpPacket) {
        /// Port of the sender.
        source: u16 = |p| p.get_source();
        /// Port of the receiver.
        destination: u16 = |p| p.get_destination();
        /// Sequence number.
        sequence: u32 = |p| p.get_sequence();
        /// Acknowledgement number.
        acknowledgement: u32 = |p| p.get_acknowledgement();
        /// Header size in units of 4 bytes, including the options.
        data_offset: u8 = |p| p.get_data_offset();
        /// Reserved bits.
        reserved: u8 = |p| p.get_reserved();
        /// Control flags. Compare with `TCPFlags`.
        flags: u8 = |p| p.get_flags();
        /// Receive window.
        window: u16 = |p| p.get_window();
        /// Checksum as it is in the segment.
        checksum: u16 = |p| p.get_checksum();
        /// Urgent pointer.
        urgent_ptr: u16 = |p| p.get_urgent_ptr();
        /// Header options, in order.
        options: Items<TCPOption> = |p| Items(
            p.get_options_iter()
                .map(|option| TCPOption { data: own_bytes(&option) })
                .collect(),
        );
        /// The bytes after the header.
        payload: Vec<u8> = |p| p.payload().to_vec();
    }
}

packet! {
    /// One option of a TCP header.
    TCPOption(TcpOptionPacket) {
        /// Kind of option. Compare with `TCPOptionNumber`.
        number: u8 = |p| p.get_number().0;
        /// Size of the option in bytes, or None for a 1-byte option.
        length: Option<u8> = |p| p.get_length().first().copied();
        /// The bytes after the length.
        data: Vec<u8> = |p| p.payload().to_vec();
    }
}

/// pnet's option views run to the end of the header. Keep one option only.
fn own_bytes(option: &TcpOptionPacket<'_>) -> Box<[u8]> {
    let bytes = option.packet();
    bytes[..option.packet_size().min(bytes.len())].into()
}
