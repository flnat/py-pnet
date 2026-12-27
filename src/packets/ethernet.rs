use pnet::packet::Packet;
use pnet::packet::ethernet::{EtherType, EthernetPacket, MutableEthernetPacket};

use crate::packets::build::{AddressInput, Build, PayloadInput, UInt};
use crate::support::address::MACAddress;

packet! {
    /// An Ethernet frame.
    Ethernet(EthernetPacket, MutableEthernetPacket) {
        /// Link-layer address of the receiver.
        destination: MACAddress = |p| p.get_destination().into(),
            AddressInput<MACAddress> => |p, v| p.set_destination(v.into());
        /// Link-layer address of the sender.
        source: MACAddress = |p| p.get_source().into(),
            AddressInput<MACAddress> => |p, v| p.set_source(v.into());
        /// Protocol of the payload. Compare with `EtherType`.
        ethertype: u16 = |p| p.get_ethertype().0,
            UInt<u16, 16> => |p, v| p.set_ethertype(EtherType(v));
        /// Everything after the header, including any padding.
        payload(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for Ethernet {
    type Header = MutableEthernetPacket<'static>;
}
