use std::net::Ipv4Addr;

use pnet::packet::arp::{
    ArpHardwareType, ArpHardwareTypes, ArpOperation, ArpPacket, MutableArpPacket,
};
use pnet::packet::ethernet::{EtherType, EtherTypes};
use pyo3::PyResult;

use crate::packets::build::{AddressInput, Build, Draft, UInt};
use crate::support::address::MACAddress;

packet! {
    /// An ARP packet for IPv4 over Ethernet.
    ARP(ArpPacket, MutableArpPacket) {
        /// Kind of link, Ethernet by default. Compare with `ARPHardwareType`.
        hardware_type(omitted): u16 = |p| p.get_hardware_type().0,
            UInt<u16, 16> => |p, v| p.set_hardware_type(ArpHardwareType(v));
        /// Kind of protocol address, IPv4 by default. Compare with `EtherType`.
        protocol_type(omitted): u16 = |p| p.get_protocol_type().0,
            UInt<u16, 16> => |p, v| p.set_protocol_type(EtherType(v));
        /// Size of a link-layer address in bytes.
        hw_addr_len(omitted): u8 = |p| p.get_hw_addr_len(),
            Option<UInt<u8, 8>> => |p, v| p.set_hw_addr_len(v);
        /// Size of a protocol address in bytes.
        proto_addr_len(omitted): u8 = |p| p.get_proto_addr_len(),
            Option<UInt<u8, 8>> => |p, v| p.set_proto_addr_len(v);
        /// Request or reply. Compare with `ARPOperation`.
        operation: u16 = |p| p.get_operation().0,
            UInt<u16, 16> => |p, v| p.set_operation(ArpOperation(v));
        /// Link-layer address of the sender.
        sender_hw_addr: MACAddress = |p| p.get_sender_hw_addr().into(),
            AddressInput<MACAddress> => |p, v| p.set_sender_hw_addr(v.into());
        /// IPv4 address of the sender.
        sender_proto_addr: Ipv4Addr = |p| p.get_sender_proto_addr(),
            AddressInput<Ipv4Addr> => |p, v| p.set_sender_proto_addr(v);
        /// Link-layer address of the target, all zero in a request.
        target_hw_addr: MACAddress = |p| p.get_target_hw_addr().into(),
            AddressInput<MACAddress> => |p, v| p.set_target_hw_addr(v.into());
        /// IPv4 address of the target.
        target_proto_addr: Ipv4Addr = |p| p.get_target_proto_addr(),
            AddressInput<Ipv4Addr> => |p, v| p.set_target_proto_addr(v);
    }
}

impl Build for ARP {
    type Header = MutableArpPacket<'static>;

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.set_hardware_type(ArpHardwareTypes::Ethernet);
        draft.set_protocol_type(EtherTypes::Ipv4);
        draft.compute("hw_addr_len");
        draft.compute("proto_addr_len");
    }

    fn stated_size(data: &[u8]) -> Option<usize> {
        let packet = ArpPacket::new(data)?;
        let addresses =
            usize::from(packet.get_hw_addr_len()) + usize::from(packet.get_proto_addr_len());
        Some(8 + 2 * addresses)
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        if draft.computes("hw_addr_len") {
            draft.set_hw_addr_len(6);
        }
        if draft.computes("proto_addr_len") {
            draft.set_proto_addr_len(4);
        }
        Ok(draft.join())
    }
}
