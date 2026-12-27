use pnet::packet::Packet;
use pnet::packet::icmp::destination_unreachable::{
    DestinationUnreachablePacket, MutableDestinationUnreachablePacket,
};
use pnet::packet::icmp::echo_reply::{EchoReplyPacket, MutableEchoReplyPacket};
use pnet::packet::icmp::echo_request::{EchoRequestPacket, MutableEchoRequestPacket};
use pnet::packet::icmp::time_exceeded::{MutableTimeExceededPacket, TimeExceededPacket};
use pnet::packet::icmp::{IcmpCode, IcmpPacket, IcmpType, IcmpTypes, MutableIcmpPacket, checksum};
use pyo3::PyResult;

use crate::packets::build::{Build, Draft, Header, PayloadInput, UInt};

packet! {
    /// Any ICMP message, with everything after the checksum as its payload.
    ICMP(IcmpPacket, MutableIcmpPacket) {
        /// Kind of message. Compare with `ICMPType`.
        icmp_type: u8 = |p| p.get_icmp_type().0,
            UInt<u8, 8> => |p, v| p.set_icmp_type(IcmpType(v));
        /// Reason within the kind of message.
        icmp_code(omitted): u8 = |p| p.get_icmp_code().0,
            UInt<u8, 8> => |p, v| p.set_icmp_code(IcmpCode(v));
        /// Checksum as it is in the message.
        checksum(omitted): u16 = |p| p.get_checksum(),
            Option<UInt<u16, 16>> => |p, v| p.set_checksum(v);
        /// The bytes after the checksum.
        payload(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

packet! {
    /// An ICMP echo request, as sent by ping.
    ICMPEchoRequest(EchoRequestPacket, MutableEchoRequestPacket) {
        /// Kind of message, echo request by default. Compare with `ICMPType`.
        icmp_type(omitted): u8 = |p| p.get_icmp_type().0,
            UInt<u8, 8> => |p, v| p.set_icmp_type(IcmpType(v));
        /// Always 0 in a valid message. Compare with `ICMPEchoCode`.
        icmp_code(omitted): u8 = |p| p.get_icmp_code().0,
            UInt<u8, 8> => |p, v| p.set_icmp_code(IcmpCode(v));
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
    /// An ICMP echo reply, the answer to an echo request.
    ICMPEchoReply(EchoReplyPacket, MutableEchoReplyPacket) {
        /// Kind of message, echo reply by default. Compare with `ICMPType`.
        icmp_type(omitted): u8 = |p| p.get_icmp_type().0,
            UInt<u8, 8> => |p, v| p.set_icmp_type(IcmpType(v));
        /// Always 0 in a valid message. Compare with `ICMPEchoCode`.
        icmp_code(omitted): u8 = |p| p.get_icmp_code().0,
            UInt<u8, 8> => |p, v| p.set_icmp_code(IcmpCode(v));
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

packet! {
    /// An ICMP message that says a packet could not be delivered.
    ICMPDestinationUnreachable(
        DestinationUnreachablePacket,
        MutableDestinationUnreachablePacket
    ) {
        /// Kind of message, destination unreachable by default. Compare with
        /// `ICMPType`.
        icmp_type(omitted): u8 = |p| p.get_icmp_type().0,
            UInt<u8, 8> => |p, v| p.set_icmp_type(IcmpType(v));
        /// Reason. Compare with `ICMPDestinationUnreachableCode`.
        icmp_code(omitted): u8 = |p| p.get_icmp_code().0,
            UInt<u8, 8> => |p, v| p.set_icmp_code(IcmpCode(v));
        /// Checksum as it is in the message.
        checksum(omitted): u16 = |p| p.get_checksum(),
            Option<UInt<u16, 16>> => |p, v| p.set_checksum(v);
        /// Not used by the protocol.
        unused(omitted): u16 = |p| p.get_unused(),
            UInt<u16, 16> => |p, v| p.set_unused(v);
        /// Largest packet that fits, if the packet needed fragmentation.
        next_hop_mtu(omitted): u16 = |p| p.get_next_hop_mtu(),
            UInt<u16, 16> => |p, v| p.set_next_hop_mtu(v);
        /// Start of the packet that was not delivered.
        payload(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

packet! {
    /// An ICMP message that says a packet took too many hops or too long.
    ICMPTimeExceeded(TimeExceededPacket, MutableTimeExceededPacket) {
        /// Kind of message, time exceeded by default. Compare with `ICMPType`.
        icmp_type(omitted): u8 = |p| p.get_icmp_type().0,
            UInt<u8, 8> => |p, v| p.set_icmp_type(IcmpType(v));
        /// Reason. Compare with `ICMPTimeExceededCode`.
        icmp_code(omitted): u8 = |p| p.get_icmp_code().0,
            UInt<u8, 8> => |p, v| p.set_icmp_code(IcmpCode(v));
        /// Checksum as it is in the message.
        checksum(omitted): u16 = |p| p.get_checksum(),
            Option<UInt<u16, 16>> => |p, v| p.set_checksum(v);
        /// Not used by the protocol.
        unused(omitted): u32 = |p| p.get_unused(),
            UInt<u32, 32> => |p, v| p.set_unused(v);
        /// Start of the packet that was dropped.
        payload(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for ICMP {
    type Header = MutableIcmpPacket<'static>;

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.compute("checksum");
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        finish(draft)
    }
}

macro_rules! build_message {
    ($name:ident, $header:ident, $type:ident) => {
        impl Build for $name {
            type Header = $header<'static>;

            fn defaults(draft: &mut Draft<Self::Header>) {
                draft.set_icmp_type(IcmpTypes::$type);
                draft.compute("checksum");
            }

            fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
                finish(draft)
            }
        }
    };
}

build_message!(ICMPEchoRequest, MutableEchoRequestPacket, EchoRequest);
build_message!(ICMPEchoReply, MutableEchoReplyPacket, EchoReply);
build_message!(
    ICMPDestinationUnreachable,
    MutableDestinationUnreachablePacket,
    DestinationUnreachable
);
build_message!(ICMPTimeExceeded, MutableTimeExceededPacket, TimeExceeded);

/// All ICMP messages start with the same fields, so one checksum fits all.
fn finish<H: Header>(draft: &Draft<H>) -> PyResult<Vec<u8>> {
    draft.check_size("payload", u16::MAX.into())?;
    let mut data = draft.join();
    if draft.computes("checksum") {
        let mut packet = MutableIcmpPacket::new(&mut data).expect("the header is complete");
        let sum = checksum(&packet.to_immutable());
        packet.set_checksum(sum);
    }
    Ok(data)
}
