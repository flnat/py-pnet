//! Neighbour discovery: how IPv6 hosts find routers and each other.

use std::net::Ipv6Addr;

use pnet::packet::Packet;
use pnet::packet::icmpv6::ndp::{
    MutableNdpOptionPacket, MutableNeighborAdvertPacket, MutableNeighborSolicitPacket,
    MutableRedirectPacket, MutableRouterAdvertPacket, MutableRouterSolicitPacket, NdpOptionPacket,
    NdpOptionType, NeighborAdvertPacket, NeighborSolicitPacket, RedirectPacket, RouterAdvertPacket,
    RouterSolicitPacket,
};
use pnet::packet::icmpv6::{Icmpv6Code, Icmpv6Type, Icmpv6Types};
use pyo3::PyResult;

use crate::packets::build::{AddressInput, Build, Draft, Item, ItemsInput, PayloadInput, UInt};
use crate::packets::declare::Items;
use crate::packets::icmpv6::finish;

/// Options count their size in units of 8 bytes.
const UNIT: usize = 8;

packet! {
    /// One option of a neighbour discovery message.
    NDPOption(NdpOptionPacket, MutableNdpOptionPacket) {
        /// Kind of option. Compare with `NDPOptionType`.
        option_type: u8 = |p| p.get_option_type().0,
            UInt<u8, 8> => |p, v| p.set_option_type(NdpOptionType(v));
        /// Size of the option in units of 8 bytes. 0 is not valid.
        length(omitted): u8 = |p| p.get_length(),
            Option<UInt<u8, 8>> => |p, v| p.set_length(v);
        /// The bytes after the length. Unless you pass a number for `length`
        /// too, zeros fill up the option to a multiple of 8 bytes.
        data(omitted): Vec<u8> = |p| {
                let data = &p.packet()[NDPOption::header_size()..];
                data[..NDPOption::extension_size(p.packet()).min(data.len())].to_vec()
            },
            PayloadInput => |p, v| p.put_extension(v);
    }
}

impl Item for NDPOption {
    fn data(&self) -> &[u8] {
        &self.data
    }
}

impl Build for NDPOption {
    type Header = MutableNdpOptionPacket<'static>;

    const HEADER_LENGTH: Option<(&'static str, &'static str)> = Some(("data", "length"));
    const UNIT: usize = UNIT;

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.compute("length");
    }

    /// pnet computes this in 8 bits, which is too few for 256 bytes or more. A
    /// length of 0 is not valid, so the data goes on to the end.
    fn extension_size(data: &[u8]) -> usize {
        let size = Self::stated_size(data).filter(|size| *size > 0);
        size.unwrap_or(data.len()) - Self::header_size()
    }

    fn stated_size(data: &[u8]) -> Option<usize> {
        NdpOptionPacket::new(data).map(|p| usize::from(p.get_length()) * UNIT)
    }

    fn accepts_extension(_size: usize) -> bool {
        true
    }

    /// Nothing follows the data.
    fn has_possible_parts(draft: &Draft<Self::Header>) -> bool {
        draft.parts.is_empty() && draft.payload_len() == 0
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        if draft.computes("length") {
            draft.pad_extension(UNIT);
            let units = u8::try_from(draft.header_len() / UNIT)
                .map_err(|_| draft.error("data", "is too large"))?;
            draft.set_length(units);
        }
        Ok(draft.join())
    }
}

/// The options that fill the rest of a message.
fn options(mut rest: &[u8]) -> Items<NDPOption> {
    let mut options = Vec::new();
    while let Some(option) = NdpOptionPacket::new(rest) {
        // RFC 4861 wants the whole message to be dropped.
        assert!(option.get_length() > 0, "the length of an option is zero");
        let size = usize::from(option.get_length()) * UNIT;
        let (data, after) = rest.split_at(size.min(rest.len()));
        options.push(NDPOption {
            data: data.into(),
            recipe: None,
        });
        rest = after;
    }
    Items(options)
}

macro_rules! build_message {
    ($name:ident, $header:ident, $type:ident) => {
        impl Build for $name {
            type Header = $header<'static>;

            fn defaults(draft: &mut Draft<Self::Header>) {
                draft.set_icmpv6_type(Icmpv6Types::$type);
                draft.compute("checksum");
            }

            fn extension_size(data: &[u8]) -> usize {
                data.len() - Self::header_size()
            }

            fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
                finish(draft, "options")
            }
        }
    };
}

packet! {
    /// A question to all routers on the link: who is there?
    ///
    /// The checksum covers the IPv6 addresses, so building leaves it at zero.
    /// Call `with_checksum` to fill it in.
    ICMPv6RouterSolicit(RouterSolicitPacket, MutableRouterSolicitPacket, with_checksum) {
        /// Kind of message, router solicit by default. Compare with `ICMPv6Type`.
        icmpv6_type(omitted): u8 = |p| p.get_icmpv6_type().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_type(Icmpv6Type(v));
        /// Always 0 in a valid message. Compare with `NDPCode`.
        icmpv6_code(omitted): u8 = |p| p.get_icmpv6_code().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_code(Icmpv6Code(v));
        /// Checksum as it is in the message.
        checksum(omitted): u16 = |p| p.get_checksum(),
            Option<UInt<u16, 16>> => |p, v| p.set_checksum(v);
        /// Reserved bits, zero by default.
        reserved(omitted): u32 = |p| p.get_reserved(),
            UInt<u32, 32> => |p, v| p.set_reserved(v);
        /// The options in the order of the message.
        options(omitted): Items<NDPOption> = |p| options(&p.packet()[ICMPv6RouterSolicit::header_size()..]),
            ItemsInput<NDPOption> => |p, v| p.put_extension(v.bytes);
    }
}

build_message!(
    ICMPv6RouterSolicit,
    MutableRouterSolicitPacket,
    RouterSolicit
);

packet! {
    /// A router says that it is there, and how hosts set themselves up.
    ///
    /// The checksum covers the IPv6 addresses, so building leaves it at zero.
    /// Call `with_checksum` to fill it in.
    ICMPv6RouterAdvert(RouterAdvertPacket, MutableRouterAdvertPacket, with_checksum) {
        /// Kind of message, router advert by default. Compare with `ICMPv6Type`.
        icmpv6_type(omitted): u8 = |p| p.get_icmpv6_type().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_type(Icmpv6Type(v));
        /// Always 0 in a valid message. Compare with `NDPCode`.
        icmpv6_code(omitted): u8 = |p| p.get_icmpv6_code().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_code(Icmpv6Code(v));
        /// Checksum as it is in the message.
        checksum(omitted): u16 = |p| p.get_checksum(),
            Option<UInt<u16, 16>> => |p, v| p.set_checksum(v);
        /// Hop limit that hosts should use, or 0 if the router does not say.
        hop_limit(omitted): u8 = |p| p.get_hop_limit(),
            UInt<u8, 8> => |p, v| p.set_hop_limit(v);
        /// How hosts get an address. Compare with `ICMPv6RouterAdvertFlags`.
        flags(omitted): u8 = |p| p.get_flags(),
            UInt<u8, 8> => |p, v| p.set_flags(v);
        /// Seconds for which hosts may use the router as their default, or 0 if
        /// they should not.
        lifetime(omitted): u16 = |p| p.get_lifetime(),
            UInt<u16, 16> => |p, v| p.set_lifetime(v);
        /// Milliseconds for which a neighbour counts as reachable after it
        /// answered, or 0 if the router does not say.
        reachable_time(omitted): u32 = |p| p.get_reachable_time(),
            UInt<u32, 32> => |p, v| p.set_reachable_time(v);
        /// Milliseconds between two solicitations, or 0 if the router does not
        /// say.
        retrans_time(omitted): u32 = |p| p.get_retrans_time(),
            UInt<u32, 32> => |p, v| p.set_retrans_time(v);
        /// The options in the order of the message.
        options(omitted): Items<NDPOption> = |p| options(&p.packet()[ICMPv6RouterAdvert::header_size()..]),
            ItemsInput<NDPOption> => |p, v| p.put_extension(v.bytes);
    }
}

build_message!(ICMPv6RouterAdvert, MutableRouterAdvertPacket, RouterAdvert);

packet! {
    /// A question for the link-layer address of an IPv6 address, like an ARP request.
    ///
    /// The checksum covers the IPv6 addresses, so building leaves it at zero.
    /// Call `with_checksum` to fill it in.
    ICMPv6NeighborSolicit(NeighborSolicitPacket, MutableNeighborSolicitPacket, with_checksum) {
        /// Kind of message, neighbor solicit by default. Compare with `ICMPv6Type`.
        icmpv6_type(omitted): u8 = |p| p.get_icmpv6_type().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_type(Icmpv6Type(v));
        /// Always 0 in a valid message. Compare with `NDPCode`.
        icmpv6_code(omitted): u8 = |p| p.get_icmpv6_code().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_code(Icmpv6Code(v));
        /// Checksum as it is in the message.
        checksum(omitted): u16 = |p| p.get_checksum(),
            Option<UInt<u16, 16>> => |p, v| p.set_checksum(v);
        /// Reserved bits, zero by default.
        reserved(omitted): u32 = |p| p.get_reserved(),
            UInt<u32, 32> => |p, v| p.set_reserved(v);
        /// The address that the question is about.
        target_addr: Ipv6Addr = |p| p.get_target_addr(),
            AddressInput<Ipv6Addr> => |p, v| p.set_target_addr(v);
        /// The options in the order of the message.
        options(omitted): Items<NDPOption> = |p| options(&p.packet()[ICMPv6NeighborSolicit::header_size()..]),
            ItemsInput<NDPOption> => |p, v| p.put_extension(v.bytes);
    }
}

build_message!(
    ICMPv6NeighborSolicit,
    MutableNeighborSolicitPacket,
    NeighborSolicit
);

packet! {
    /// The answer to a neighbour solicitation, like an ARP reply.
    ///
    /// The checksum covers the IPv6 addresses, so building leaves it at zero.
    /// Call `with_checksum` to fill it in.
    ICMPv6NeighborAdvert(NeighborAdvertPacket, MutableNeighborAdvertPacket, with_checksum) {
        /// Kind of message, neighbor advert by default. Compare with `ICMPv6Type`.
        icmpv6_type(omitted): u8 = |p| p.get_icmpv6_type().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_type(Icmpv6Type(v));
        /// Always 0 in a valid message. Compare with `NDPCode`.
        icmpv6_code(omitted): u8 = |p| p.get_icmpv6_code().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_code(Icmpv6Code(v));
        /// Checksum as it is in the message.
        checksum(omitted): u16 = |p| p.get_checksum(),
            Option<UInt<u16, 16>> => |p, v| p.set_checksum(v);
        /// What the answer means. Compare with `ICMPv6NeighborAdvertFlags`.
        flags(omitted): u8 = |p| p.get_flags(),
            UInt<u8, 8> => |p, v| p.set_flags(v);
        /// Reserved bits, zero by default.
        reserved(omitted): u32 = |p| p.get_reserved(),
            UInt<u32, 24> => |p, v| p.set_reserved(v);
        /// The address that the answer is about.
        target_addr: Ipv6Addr = |p| p.get_target_addr(),
            AddressInput<Ipv6Addr> => |p, v| p.set_target_addr(v);
        /// The options in the order of the message.
        options(omitted): Items<NDPOption> = |p| options(&p.packet()[ICMPv6NeighborAdvert::header_size()..]),
            ItemsInput<NDPOption> => |p, v| p.put_extension(v.bytes);
    }
}

build_message!(
    ICMPv6NeighborAdvert,
    MutableNeighborAdvertPacket,
    NeighborAdvert
);

packet! {
    /// A router tells a host about a better first hop.
    ///
    /// The checksum covers the IPv6 addresses, so building leaves it at zero.
    /// Call `with_checksum` to fill it in.
    ICMPv6Redirect(RedirectPacket, MutableRedirectPacket, with_checksum) {
        /// Kind of message, redirect by default. Compare with `ICMPv6Type`.
        icmpv6_type(omitted): u8 = |p| p.get_icmpv6_type().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_type(Icmpv6Type(v));
        /// Always 0 in a valid message. Compare with `NDPCode`.
        icmpv6_code(omitted): u8 = |p| p.get_icmpv6_code().0,
            UInt<u8, 8> => |p, v| p.set_icmpv6_code(Icmpv6Code(v));
        /// Checksum as it is in the message.
        checksum(omitted): u16 = |p| p.get_checksum(),
            Option<UInt<u16, 16>> => |p, v| p.set_checksum(v);
        /// Reserved bits, zero by default.
        reserved(omitted): u32 = |p| p.get_reserved(),
            UInt<u32, 32> => |p, v| p.set_reserved(v);
        /// The better first hop.
        target_addr: Ipv6Addr = |p| p.get_target_addr(),
            AddressInput<Ipv6Addr> => |p, v| p.set_target_addr(v);
        /// The destination that it is better for.
        dest_addr: Ipv6Addr = |p| p.get_dest_addr(),
            AddressInput<Ipv6Addr> => |p, v| p.set_dest_addr(v);
        /// The options in the order of the message.
        options(omitted): Items<NDPOption> = |p| options(&p.packet()[ICMPv6Redirect::header_size()..]),
            ItemsInput<NDPOption> => |p, v| p.put_extension(v.bytes);
    }
}

build_message!(ICMPv6Redirect, MutableRedirectPacket, Redirect);
