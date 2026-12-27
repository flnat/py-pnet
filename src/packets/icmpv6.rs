use std::net::IpAddr;

use pnet::packet::Packet;
use pnet::packet::icmpv6::{Icmpv6Code, Icmpv6Packet, Icmpv6Type, MutableIcmpv6Packet, checksum};
use pyo3::PyResult;

use crate::packets::build::{Build, Draft, PayloadInput, UInt};
use crate::support::errors::packet_error;

packet! {
    /// Any ICMPv6 message, with everything after the checksum as its payload.
    ///
    /// The checksum covers the IPv6 addresses, so building leaves it at zero.
    /// Call `with_checksum` to fill it in.
    ICMPv6(Icmpv6Packet, MutableIcmpv6Packet, with_checksum) {
        /// Kind of message. Compare with `ICMPv6Type`.
        icmpv6_type: u8 = |p| p.get_icmpv6_type().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_type(Icmpv6Type(v));
        /// Reason within the kind of message.
        icmpv6_code(omitted): u8 = |p| p.get_icmpv6_code().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_code(Icmpv6Code(v));
        /// Checksum as it is in the message.
        checksum(omitted): u16 = |p| p.get_checksum(),
            Option<UInt<u16, 16>> => |p, v| p.set_checksum(v);
        /// The bytes after the checksum.
        payload(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for ICMPv6 {
    type Header = MutableIcmpv6Packet<'static>;

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.compute("checksum");
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        draft.check_size("payload", u16::MAX.into())?;
        let mut data = draft.join();
        if draft.computes("checksum") {
            let mut packet = MutableIcmpv6Packet::new(&mut data).expect("the header is complete");
            let sum = match draft.addresses()? {
                None => 0,
                Some((IpAddr::V6(source), IpAddr::V6(destination))) => {
                    checksum(&packet.to_immutable(), &source, &destination)
                }
                Some(_) => {
                    return Err(packet_error(
                        "the checksum of ICMPv6 needs IPv6 addresses".into(),
                    ));
                }
            };
            packet.set_checksum(sum);
        }
        Ok(data)
    }
}
