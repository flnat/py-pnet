"""Neighbour discovery messages and their options."""

from ipaddress import IPv6Address
from typing import Any

import pytest
from scapy.layers.inet import UDP as ScapyUDP
from scapy.layers.inet6 import (
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6ND_RA,
    ICMPv6ND_Redirect,
    ICMPv6ND_RS,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptMTU,
    ICMPv6NDOptPrefixInfo,
    ICMPv6NDOptRedirectedHdr,
    ICMPv6NDOptSrcLLAddr,
)
from scapy.layers.inet6 import IPv6 as ScapyIPv6

from pnet.packet import (
    ICMPv6NeighborAdvert,
    ICMPv6NeighborAdvertFlags,
    ICMPv6NeighborSolicit,
    ICMPv6Redirect,
    ICMPv6RouterAdvert,
    ICMPv6RouterAdvertFlags,
    ICMPv6RouterSolicit,
    ICMPv6Type,
    MACAddress,
    NDPCode,
    NDPOption,
    NDPOptionType,
    PacketError,
)
from tests.packets.samples import BUILD, DESTINATION6, SOURCE6

MAC = "02:00:00:00:00:01"
TARGET, OTHER = "2001:db8::8", "2001:db8::9"
MESSAGES: list[Any] = [
    ICMPv6RouterSolicit, ICMPv6RouterAdvert, ICMPv6NeighborSolicit,
    ICMPv6NeighborAdvert, ICMPv6Redirect,
]  # fmt: skip


def source_address() -> NDPOption:
    return NDPOption(option_type=NDPOptionType.SOURCE_LL_ADDR, data=MACAddress(MAC))


# Bytes worked out by hand, next to the value of every field.
SAMPLES: list[tuple[Any, str, dict[str, Any]]] = [
    (
        NDPOption,
        "05 01 0000 000005dc",
        {
            "option_type": NDPOptionType.MTU,
            "length": 1,
            "data": bytes.fromhex("0000 000005dc"),
        },
    ),
    (
        ICMPv6RouterSolicit,
        "85 00 abcd 12345678 01 01 020000000001",
        {
            "icmpv6_type": ICMPv6Type.ROUTER_SOLICIT,
            "icmpv6_code": NDPCode.NO_CODE,
            "checksum": 0xABCD,
            "reserved": 0x12345678,
            "options": (source_address(),),
        },
    ),
    (
        ICMPv6RouterAdvert,
        "86 00 abcd 40 c0 0708 00000102 00000304 05 01 0000000005dc01 01 020000000001",
        {
            "icmpv6_type": ICMPv6Type.ROUTER_ADVERT,
            "icmpv6_code": NDPCode.NO_CODE,
            "checksum": 0xABCD,
            "hop_limit": 64,
            "flags": ICMPv6RouterAdvertFlags.MANAGED_ADDRESS_CONF
            | ICMPv6RouterAdvertFlags.OTHER_CONF,
            "lifetime": 1800,
            "reachable_time": 0x102,
            "retrans_time": 0x304,
            "options": (
                NDPOption(option_type=5, data=b"\0\0\0\0\5\xdc"),
                source_address(),
            ),
        },
    ),
    (
        ICMPv6NeighborSolicit,
        "87 00 abcd 12345678 20010db8000000000000000000000008 01 01 020000000001",
        {
            "icmpv6_type": ICMPv6Type.NEIGHBOR_SOLICIT,
            "icmpv6_code": NDPCode.NO_CODE,
            "checksum": 0xABCD,
            "reserved": 0x12345678,
            "target_addr": IPv6Address(TARGET),
            "options": (source_address(),),
        },
    ),
    (
        ICMPv6NeighborAdvert,
        "88 00 abcd 60 123456 20010db8000000000000000000000008",
        {
            "icmpv6_type": ICMPv6Type.NEIGHBOR_ADVERT,
            "icmpv6_code": NDPCode.NO_CODE,
            "checksum": 0xABCD,
            "flags": ICMPv6NeighborAdvertFlags.SOLICITED
            | ICMPv6NeighborAdvertFlags.OVERRIDE,
            "reserved": 0x123456,
            "target_addr": IPv6Address(TARGET),
            "options": (),
        },
    ),
    (
        ICMPv6Redirect,
        "89 00 abcd 12345678 20010db8000000000000000000000008"
        "20010db8000000000000000000000009 01 01 020000000001",
        {
            "icmpv6_type": ICMPv6Type.REDIRECT,
            "icmpv6_code": NDPCode.NO_CODE,
            "checksum": 0xABCD,
            "reserved": 0x12345678,
            "target_addr": IPv6Address(TARGET),
            "dest_addr": IPv6Address(OTHER),
            "options": (source_address(),),
        },
    ),
]


@pytest.mark.parametrize(("cls", "text", "fields"), SAMPLES)
def test_reads_and_builds_known_bytes(
    cls: Any, text: str, fields: dict[str, Any]
) -> None:
    data = bytes.fromhex(text)
    packet = cls.parse(data)

    assert {name: getattr(packet, name) for name in fields} == fields
    assert bytes(cls(**fields)) == data


def redirected(size: int) -> Any:
    return ScapyIPv6(src=SOURCE6, dst=OTHER) / ScapyUDP(sport=1, dport=2) / bytes(size)


@pytest.mark.parametrize(
    ("message", "scapy"),
    [
        (
            ICMPv6RouterSolicit(options=[source_address()]),
            ICMPv6ND_RS() / ICMPv6NDOptSrcLLAddr(lladdr=MAC),
        ),
        (
            ICMPv6RouterAdvert(
                hop_limit=64,
                lifetime=1800,
                options=[
                    NDPOption(
                        option_type=NDPOptionType.PREFIX_INFORMATION,
                        data=b"\x40\xc0" + b"\xff" * 8 + bytes(4)
                        + IPv6Address("2001:db8::").packed,
                    ),
                    NDPOption(
                        option_type=NDPOptionType.MTU,
                        data=bytes(2) + (1500).to_bytes(4),
                    ),
                ],
            ),
            ICMPv6ND_RA(chlim=64, routerlifetime=1800, prf=0)
            / ICMPv6NDOptPrefixInfo(prefix="2001:db8::", prefixlen=64, R=0)
            / ICMPv6NDOptMTU(mtu=1500),
        ),
        (
            ICMPv6NeighborSolicit(target_addr=TARGET, options=[source_address()]),
            ICMPv6ND_NS(tgt=TARGET) / ICMPv6NDOptSrcLLAddr(lladdr=MAC),
        ),
        (
            ICMPv6NeighborAdvert(
                target_addr=TARGET,
                flags=ICMPv6NeighborAdvertFlags.ROUTER
                | ICMPv6NeighborAdvertFlags.OVERRIDE,
                options=[
                    NDPOption(
                        option_type=NDPOptionType.TARGET_LL_ADDR, data=MACAddress(MAC)
                    )
                ],
            ),
            ICMPv6ND_NA(tgt=TARGET, R=1, S=0, O=1) / ICMPv6NDOptDstLLAddr(lladdr=MAC),
        ),
        # The last one has an option of 264 bytes, which pnet cannot read.
        *(
            (
                ICMPv6Redirect(
                    target_addr=TARGET,
                    dest_addr=OTHER,
                    options=[
                        NDPOption(
                            option_type=NDPOptionType.REDIRECTED_HEADER,
                            data=bytes(6) + bytes(redirected(size)),
                        ),
                        source_address(),
                    ],
                ),
                ICMPv6ND_Redirect(tgt=TARGET, dst=OTHER)
                / ICMPv6NDOptRedirectedHdr(pkt=redirected(size))
                / ICMPv6NDOptSrcLLAddr(lladdr=MAC),
            )
            for size in (0, 208)
        ),
    ],
)  # fmt: skip
def test_messages_with_options_match_scapy(message: Any, scapy: Any) -> None:
    expected = bytes(ScapyIPv6(src=SOURCE6, dst=DESTINATION6) / scapy)[40:]

    assert message.checksum == 0
    checked = message.with_checksum(SOURCE6, DESTINATION6)
    assert bytes(checked).hex() == expected.hex()
    assert type(message).parse(expected).options == message.options


@pytest.mark.parametrize("units", [1, 31, 32, 33, 255])
def test_reads_and_builds_options_of_every_size(units: int) -> None:
    data = bytes([7]) * (units * 8 - 2)
    option = NDPOption(option_type=4, data=data)
    assert (option.length, option.data) == (units, data)
    assert NDPOption.parse(bytes(option) + b"rest").data == data

    message = ICMPv6RouterSolicit(options=[option, source_address()])
    found = ICMPv6RouterSolicit.parse(bytes(message)).options
    assert found == (option, source_address())


def test_an_option_is_filled_up_to_whole_units() -> None:
    option = NDPOption(option_type=31, data=b"1234567")

    assert bytes(option) == b"\x1f\x021234567" + bytes(7)
    assert bytes(NDPOption(option_type=31, length=9, data=b"12")) == b"\x1f\x0912"
    parsed = NDPOption.parse(bytes(option) + b"rest")
    assert bytes(parsed.replace(data=b"ab", length=None)) == b"\x1f\1ab\0\0\0\0rest"


@pytest.mark.parametrize("cls", MESSAGES)
def test_an_option_without_a_length_is_malformed(cls: Any) -> None:
    good = bytes(cls(**BUILD[cls], options=[source_address()]))
    packet = cls.parse(good + b"\1\0" + bytes(6))

    with pytest.raises(PacketError, match=rf"{cls.__name__}\.options is malformed"):
        _ = packet.options
    assert "options=<malformed>" in repr(packet)


@pytest.mark.parametrize("cls", MESSAGES)
def test_a_cut_off_option_keeps_its_bytes(cls: Any) -> None:
    whole = bytes(cls(**BUILD[cls], options=[source_address()]))

    (option,) = cls.parse(whole[:-2]).options
    assert (option.length, option.data) == (1, b"\2\0\0\0")
    assert cls.parse(whole[:-7]).options == ()
