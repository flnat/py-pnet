use pnet::packet::Packet;
use pnet::packet::ethernet::EtherType;
use pnet::packet::vlan::{ClassOfService, MutableVlanPacket, VlanPacket};

use crate::packets::build::{Build, PayloadInput, UInt};

packet! {
    /// A VLAN tag. It follows an Ethernet header with the EtherType `VLAN`.
    VLAN(VlanPacket, MutableVlanPacket) {
        /// Priority of the frame. Compare with `ClassOfService`.
        priority_code_point(omitted): u8 = |p| p.get_priority_code_point().0,
            UInt<u8, 3> => |p, v| p.set_priority_code_point(ClassOfService(v));
        /// Whether the frame may be dropped first when the network is busy.
        drop_eligible_indicator(omitted): bool = |p| p.get_drop_eligible_indicator() == 1,
            bool => |p, v| p.set_drop_eligible_indicator(v.into());
        /// Number of the VLAN.
        vlan_identifier(omitted): u16 = |p| p.get_vlan_identifier(),
            UInt<u16, 12> => |p, v| p.set_vlan_identifier(v);
        /// Protocol of the payload. Compare with `EtherType`.
        ethertype: u16 = |p| p.get_ethertype().0,
            UInt<u16, 16> => |p, v| p.set_ethertype(EtherType(v));
        /// Everything after the tag, including any padding.
        payload(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for VLAN {
    type Header = MutableVlanPacket<'static>;
}
