use pnet::packet::Packet;
use pnet::packet::ethernet::EtherType;
use pnet::packet::sll::{MutableSLLPacket, SLLPacket};
use pnet::packet::sll2::{MutableSLL2Packet, SLL2Packet};
use pyo3::PyResult;

use crate::packets::build::{Build, Draft, FixedInput, PayloadInput, Room, UInt};

/// Both headers have room for this many bytes of the address.
const ADDRESS_SIZE: usize = 8;

/// ARPHRD_ETHER in Linux.
const ETHERNET: u16 = 1;

/// Leaves out the bytes that only fill up the field.
fn address(mut field: Vec<u8>, size: usize) -> Vec<u8> {
    field.truncate(size);
    field
}

fn address_room(length: &'static str, size: usize) -> Room {
    Room {
        field: "link_layer_address",
        length,
        least: size,
        most: size,
        unit: "byte",
    }
}

packet! {
    /// The header of a Linux "cooked" capture, such as one on all interfaces
    /// (link type 113 in a pcap file).
    SLL(SLLPacket, MutableSLLPacket) {
        /// 0 if the packet was sent to this host, 1 for a broadcast, 2 for a
        /// multicast, 3 if sent to another host and 4 if sent by this host.
        packet_type(omitted): u16 = |p| p.get_packet_type(),
            UInt<u16, 16> => |p, v| p.set_packet_type(v);
        /// Kind of link, Ethernet by default. The numbers are those of
        /// `ARPHardwareType`.
        link_layer_address_type(omitted): u16 = |p| p.get_link_layer_address_type(),
            UInt<u16, 16> => |p, v| p.set_link_layer_address_type(v);
        /// Size of the sender's address in bytes. It can be more than the 8
        /// bytes that the header has room for.
        link_layer_address_len(omitted): u16 = |p| p.get_link_layer_address_len(),
            Option<UInt<u16, 16>> => |p, v| p.set_link_layer_address_len(v);
        /// Link-layer address of the sender, at most 8 bytes.
        link_layer_address: Vec<u8> = |p| {
                address(p.get_link_layer_address(), p.get_link_layer_address_len().into())
            },
            FixedInput<ADDRESS_SIZE> => |p, v| {
                let same = p.get_link_layer_address() == v.bytes;
                p.set_link_layer_address(&v.bytes);
                if p.computes("link_layer_address_len") {
                    p.set_link_layer_address_len(v.given as u16);
                }
                let size = ADDRESS_SIZE.min(p.get_link_layer_address_len().into());
                // The header can hold more than its length says, on purpose.
                let longer = v.bytes[size..].iter().any(|byte| *byte != 0);
                if !(same && longer) {
                    p.limit(v.given, address_room("link_layer_address_len", size));
                }
            };
        /// Protocol of the payload. Compare with `EtherType`.
        protocol: u16 = |p| p.get_protocol().0,
            UInt<u16, 16> => |p, v| p.set_protocol(EtherType(v));
        /// Everything after the header.
        payload(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for SLL {
    type Header = MutableSLLPacket<'static>;

    /// pnet leaves the address out of its minimum.
    fn header_size() -> usize {
        16
    }

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.set_link_layer_address_type(ETHERNET);
        draft.compute("link_layer_address_len");
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        if draft.computes("link_layer_address_len") {
            let size = draft.get_link_layer_address_len();
            draft.set_link_layer_address_len(size.min(ADDRESS_SIZE as u16));
        }
        Ok(draft.join())
    }
}

packet! {
    /// The second version of the Linux "cooked" capture header, which also
    /// names the interface (link type 276 in a pcap file).
    SLL2(SLL2Packet, MutableSLL2Packet) {
        /// Protocol of the payload. Compare with `EtherType`.
        protocol_type: u16 = |p| p.get_protocol_type().0,
            UInt<u16, 16> => |p, v| p.set_protocol_type(EtherType(v));
        /// Reserved, zero by default.
        reserved(omitted): u16 = |p| p.get_reserved(),
            UInt<u16, 16> => |p, v| p.set_reserved(v);
        /// Number of the interface on the capturing host.
        interface_index(omitted): u32 = |p| p.get_interface_index(),
            UInt<u32, 32> => |p, v| p.set_interface_index(v);
        /// Kind of link, Ethernet by default. The numbers are those of
        /// `ARPHardwareType`.
        arphrd_type(omitted): u16 = |p| p.get_arphrd_type(),
            UInt<u16, 16> => |p, v| p.set_arphrd_type(v);
        /// 0 if the packet was sent to this host, 1 for a broadcast, 2 for a
        /// multicast, 3 if sent to another host and 4 if sent by this host.
        packet_type(omitted): u8 = |p| p.get_packet_type(),
            UInt<u8, 8> => |p, v| p.set_packet_type(v);
        /// Size of the sender's address in bytes. It can be more than the 8
        /// bytes that the header has room for.
        link_layer_address_length(omitted): u8 = |p| p.get_link_layer_address_length(),
            Option<UInt<u8, 8>> => |p, v| p.set_link_layer_address_length(v);
        /// Link-layer address of the sender, at most 8 bytes.
        link_layer_address: Vec<u8> = |p| {
                address(p.get_link_layer_address(), p.get_link_layer_address_length().into())
            },
            FixedInput<ADDRESS_SIZE> => |p, v| {
                let same = p.get_link_layer_address() == v.bytes;
                p.set_link_layer_address(&v.bytes);
                if p.computes("link_layer_address_length") {
                    p.set_link_layer_address_length(v.given as u8);
                }
                let size = ADDRESS_SIZE.min(p.get_link_layer_address_length().into());
                // The header can hold more than its length says, on purpose.
                let longer = v.bytes[size..].iter().any(|byte| *byte != 0);
                if !(same && longer) {
                    p.limit(v.given, address_room("link_layer_address_length", size));
                }
            };
        /// Everything after the header.
        payload(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for SLL2 {
    type Header = MutableSLL2Packet<'static>;

    /// pnet leaves the address out of its minimum.
    fn header_size() -> usize {
        20
    }

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.set_arphrd_type(ETHERNET);
        draft.compute("link_layer_address_length");
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        if draft.computes("link_layer_address_length") {
            let size = draft.get_link_layer_address_length();
            draft.set_link_layer_address_length(size.min(ADDRESS_SIZE as u8));
        }
        Ok(draft.join())
    }
}
