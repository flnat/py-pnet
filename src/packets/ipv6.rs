use std::net::Ipv6Addr;

use pnet::packet::Packet;
use pnet::packet::ip::{IpNextHeaderProtocol, IpNextHeaderProtocols};
use pnet::packet::ipv6::{Ipv6Packet, MutableIpv6Packet};
use pyo3::PyResult;

use crate::packets::build::{AddressInput, Build, Draft, Length, PayloadInput, UInt};

packet! {
    /// An IPv6 packet. Extension headers are part of the payload.
    IPv6(Ipv6Packet, MutableIpv6Packet) {
        /// IP version, 6 in a valid packet and by default.
        version(omitted): u8 = |p| p.get_version(),
            UInt<u8, 4> => |p, v| p.set_version(v);
        /// Differentiated services and congestion notification.
        traffic_class(omitted): u8 = |p| p.get_traffic_class(),
            UInt<u8, 8> => |p, v| p.set_traffic_class(v);
        /// Shared by all packets of one flow.
        flow_label(omitted): u32 = |p| p.get_flow_label(),
            UInt<u32, 20> => |p, v| p.set_flow_label(v);
        /// Size of the payload in bytes.
        payload_length(omitted): u16 = |p| p.get_payload_length(),
            Option<UInt<u16, 16>> => |p, v| p.set_payload_length(v);
        /// Protocol of the payload. Compare with `IPProtocol`.
        next_header: u8 = |p| p.get_next_header().0,
            UInt<u8, 8> => |p, v| p.set_next_header(IpNextHeaderProtocol(v));
        /// Hops that the packet may still take, 64 by default.
        hop_limit(omitted): u8 = |p| p.get_hop_limit(),
            UInt<u8, 8> => |p, v| p.set_hop_limit(v);
        /// Address of the sender.
        source: Ipv6Addr = |p| p.get_source(),
            AddressInput<Ipv6Addr> => |p, v| p.set_source(v);
        /// Address of the receiver.
        destination: Ipv6Addr = |p| p.get_destination(),
            AddressInput<Ipv6Addr> => |p, v| p.set_destination(v);
        /// The bytes after the header, up to `payload_length`. If that is 0,
        /// all of them, unless `next_header` says that nothing follows.
        payload(omitted): Vec<u8> = |p| IPv6::body(p.packet()).to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for IPv6 {
    type Header = MutableIpv6Packet<'static>;

    const LENGTH: Option<Length> = Some(Length::OfPayload("payload_length"));

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.set_version(6);
        draft.set_hop_limit(64);
        draft.compute("payload_length");
    }

    /// A length of 0 stands for a size that does not fit the field (RFC 2675),
    /// also in captures of a computer's own large packets. Every other packet
    /// has at least one more header, unless it says that there is none.
    fn stated_size(data: &[u8]) -> Option<usize> {
        let packet = Ipv6Packet::new(data)?;
        let nothing_follows = packet.get_next_header() == IpNextHeaderProtocols::Ipv6NoNxt;
        match packet.get_payload_length() {
            0 if !nothing_follows => None,
            length => Some(Self::header_size() + usize::from(length)),
        }
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        // Unlike IPv4, the length does not count the header.
        draft.check_size("payload", draft.header_len() + usize::from(u16::MAX))?;
        if draft.computes("payload_length") {
            let length = draft.fit("payload_length", draft.payload_len())?;
            draft.set_payload_length(length);
        }
        Ok(draft.join())
    }
}
