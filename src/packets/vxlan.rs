use pnet::packet::Packet;
use pnet::packet::vxlan::{MutableVxlanPacket, VxlanPacket};

use crate::packets::build::{Build, Draft, PayloadInput, UInt};

packet! {
    /// A VXLAN header. It follows a UDP header with destination port 4789, and
    /// an Ethernet frame follows it.
    VXLAN(VxlanPacket, MutableVxlanPacket) {
        /// 0x08 by default, which says that `vni` is valid.
        flags(omitted): u8 = |p| p.get_flags(),
            UInt<u8, 8> => |p, v| p.set_flags(v);
        /// Reserved bits after the flags, zero by default.
        reserved1(omitted): u32 = |p| p.get_reserved1(),
            UInt<u32, 24> => |p, v| p.set_reserved1(v);
        /// Number of the virtual network.
        vni: u32 = |p| p.get_vni(),
            UInt<u32, 24> => |p, v| p.set_vni(v);
        /// Reserved bits after the network number, zero by default.
        reserved2(omitted): u8 = |p| p.get_reserved2(),
            UInt<u8, 8> => |p, v| p.set_reserved2(v);
        /// The Ethernet frame inside the tunnel.
        payload(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for VXLAN {
    type Header = MutableVxlanPacket<'static>;

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.set_flags(0x08);
    }
}
