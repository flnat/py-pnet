use std::net::Ipv4Addr;

use pnet::packet::Packet;
use pnet::packet::dhcp::{
    DhcpHardwareType, DhcpHardwareTypes, DhcpOperation, DhcpPacket, MutableDhcpPacket,
};
use pyo3::PyResult;

use crate::packets::build::{AddressInput, Build, Draft, FixedInput, PayloadInput, UInt};
use crate::support::address::MACAddress;

packet! {
    /// A DHCP message for IPv4 over Ethernet. Clients use UDP port 68, servers
    /// port 67.
    DHCP(DhcpPacket, MutableDhcpPacket) {
        /// Whether a client or a server sent it. Compare with `DHCPOperation`.
        op: u8 = |p| p.get_op().0,
            UInt<u8, 8> => |p, v| p.set_op(DhcpOperation(v));
        /// Kind of link, Ethernet by default. Compare with `DHCPHardwareType`.
        htype(omitted): u8 = |p| p.get_htype().0,
            UInt<u8, 8> => |p, v| p.set_htype(DhcpHardwareType(v));
        /// Size of the client's link-layer address in bytes.
        hlen(omitted): u8 = |p| p.get_hlen(),
            Option<UInt<u8, 8>> => |p, v| p.set_hlen(v);
        /// How many relays have forwarded the message.
        hops(omitted): u8 = |p| p.get_hops(),
            UInt<u8, 8> => |p, v| p.set_hops(v);
        /// Number that a request and its answers share.
        xid(omitted): u32 = |p| p.get_xid(),
            UInt<u32, 32> => |p, v| p.set_xid(v);
        /// Seconds since the client started to ask.
        secs(omitted): u16 = |p| p.get_secs(),
            UInt<u16, 16> => |p, v| p.set_secs(v);
        /// 0x8000 asks the server to answer with a broadcast.
        flags(omitted): u16 = |p| p.get_flags(),
            UInt<u16, 16> => |p, v| p.set_flags(v);
        /// Address that the client already uses, or 0.0.0.0.
        ciaddr(omitted): Ipv4Addr = |p| p.get_ciaddr(),
            AddressInput<Ipv4Addr> => |p, v| p.set_ciaddr(v);
        /// Address that the server gives to the client, or 0.0.0.0.
        yiaddr(omitted): Ipv4Addr = |p| p.get_yiaddr(),
            AddressInput<Ipv4Addr> => |p, v| p.set_yiaddr(v);
        /// Address of the server to start from, or 0.0.0.0.
        siaddr(omitted): Ipv4Addr = |p| p.get_siaddr(),
            AddressInput<Ipv4Addr> => |p, v| p.set_siaddr(v);
        /// Address of the first relay, or 0.0.0.0.
        giaddr(omitted): Ipv4Addr = |p| p.get_giaddr(),
            AddressInput<Ipv4Addr> => |p, v| p.set_giaddr(v);
        /// Link-layer address of the client.
        chaddr: MACAddress = |p| p.get_chaddr().into(),
            AddressInput<MACAddress> => |p, v| p.set_chaddr(v.into());
        /// The 10 bytes after the client's link-layer address.
        chaddr_pad(omitted): Vec<u8> = |p| p.get_chaddr_pad(),
            FixedInput<10> => |p, v| p.set_chaddr_pad(&v.bytes);
        /// Name of the server, filled up with zeros to 64 bytes.
        sname(omitted): Vec<u8> = |p| p.get_sname(),
            FixedInput<64> => |p, v| p.set_sname(&v.bytes);
        /// Name of the file to start from, filled up with zeros to 128 bytes.
        file(omitted): Vec<u8> = |p| p.get_file(),
            FixedInput<128> => |p, v| p.set_file(&v.bytes);
        /// Everything after the fixed fields. DHCP puts the bytes 63 82 53 63
        /// before the first option.
        options(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for DHCP {
    type Header = MutableDhcpPacket<'static>;

    /// pnet leaves the last three fields before the options out of its minimum.
    fn header_size() -> usize {
        236
    }

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.set_htype(DhcpHardwareTypes::Ethernet);
        draft.compute("hlen");
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        if draft.computes("hlen") {
            draft.set_hlen(6);
        }
        Ok(draft.join())
    }
}
