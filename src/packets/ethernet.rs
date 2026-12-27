use pnet::packet::Packet;
use pnet::packet::ethernet::EthernetPacket;

use crate::support::address::MACAddress;

packet! {
    /// An Ethernet frame.
    Ethernet(EthernetPacket) {
        /// Link-layer address of the receiver.
        destination: MACAddress = |p| p.get_destination().into();
        /// Link-layer address of the sender.
        source: MACAddress = |p| p.get_source().into();
        /// Protocol of the payload. Compare with `EtherType`.
        ethertype: u16 = |p| p.get_ethertype().0;
        /// Everything after the header, including any padding.
        payload: Vec<u8> = |p| p.payload().to_vec();
    }
}
