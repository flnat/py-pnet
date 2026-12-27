use std::net::IpAddr;

use pnet::packet::Packet;
use pnet::packet::icmpv6::echo_reply::{EchoReplyPacket, MutableEchoReplyPacket};
use pnet::packet::icmpv6::echo_request::{EchoRequestPacket, MutableEchoRequestPacket};
use pnet::packet::icmpv6::{
    Icmpv6Code, Icmpv6Packet, Icmpv6Type, Icmpv6Types, MutableIcmpv6Packet, checksum,
};
use pyo3::PyResult;

use crate::packets::build::{Build, Draft, Header, PayloadInput, UInt};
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

packet! {
    /// An ICMPv6 echo request, as sent by ping.
    ///
    /// The checksum covers the IPv6 addresses, so building leaves it at zero.
    /// Call `with_checksum` to fill it in.
    ICMPv6EchoRequest(EchoRequestPacket, MutableEchoRequestPacket, with_checksum) {
        /// Kind of message, echo request by default. Compare with `ICMPv6Type`.
        icmpv6_type(omitted): u8 = |p| p.get_icmpv6_type().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_type(Icmpv6Type(v));
        /// Always 0 in a valid message. Compare with `ICMPv6EchoCode`.
        icmpv6_code(omitted): u8 = |p| p.get_icmpv6_code().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_code(Icmpv6Code(v));
        /// Checksum as it is in the message.
        checksum(omitted): u16 = |p| p.get_checksum(),
            Option<UInt<u16, 16>> => |p, v| p.set_checksum(v);
        /// Tells apart the requests of different programs.
        identifier(omitted): u16 = |p| p.get_identifier(),
            UInt<u16, 16> => |p, v| p.set_identifier(v);
        /// Tells apart the requests of one program.
        sequence_number(omitted): u16 = |p| p.get_sequence_number(),
            UInt<u16, 16> => |p, v| p.set_sequence_number(v);
        /// Data that the reply sends back.
        payload(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

packet! {
    /// An ICMPv6 echo reply, the answer to an echo request.
    ///
    /// The checksum covers the IPv6 addresses, so building leaves it at zero.
    /// Call `with_checksum` to fill it in.
    ICMPv6EchoReply(EchoReplyPacket, MutableEchoReplyPacket, with_checksum) {
        /// Kind of message, echo reply by default. Compare with `ICMPv6Type`.
        icmpv6_type(omitted): u8 = |p| p.get_icmpv6_type().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_type(Icmpv6Type(v));
        /// Always 0 in a valid message. Compare with `ICMPv6EchoCode`.
        icmpv6_code(omitted): u8 = |p| p.get_icmpv6_code().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_code(Icmpv6Code(v));
        /// Checksum as it is in the message.
        checksum(omitted): u16 = |p| p.get_checksum(),
            Option<UInt<u16, 16>> => |p, v| p.set_checksum(v);
        /// Identifier of the request.
        identifier(omitted): u16 = |p| p.get_identifier(),
            UInt<u16, 16> => |p, v| p.set_identifier(v);
        /// Sequence number of the request.
        sequence_number(omitted): u16 = |p| p.get_sequence_number(),
            UInt<u16, 16> => |p, v| p.set_sequence_number(v);
        /// Data of the request.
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
        finish(draft, "payload")
    }
}

macro_rules! build_message {
    ($name:ident, $header:ident, $type:ident) => {
        impl Build for $name {
            type Header = $header<'static>;

            fn defaults(draft: &mut Draft<Self::Header>) {
                draft.set_icmpv6_type(Icmpv6Types::$type);
                draft.compute("checksum");
            }

            fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
                finish(draft, "payload")
            }
        }
    };
}

build_message!(ICMPv6EchoRequest, MutableEchoRequestPacket, EchoRequest);
build_message!(ICMPv6EchoReply, MutableEchoReplyPacket, EchoReply);

/// All ICMPv6 messages start with the same fields, so one checksum fits all.
/// `rest` names the field of variable size.
pub fn finish<H: Header>(draft: &Draft<H>, rest: &str) -> PyResult<Vec<u8>> {
    draft.check_size(rest, u16::MAX.into())?;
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
