"""The headers between an IPv6 header and its payload."""

from typing import Any

import pytest
from scapy.layers.inet import UDP as ScapyUDP
from scapy.layers.inet6 import IPv6 as ScapyIPv6
from scapy.layers.inet6 import (
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrSegmentRouting,
    PadN,
    RouterAlert,
)

from pnet.packet import (
    UDP,
    IPProtocol,
    IPv6,
    IPv6Destination,
    IPv6Extension,
    IPv6Fragment,
    IPv6HopByHop,
    IPv6Routing,
)
from tests.packets.samples import DESTINATION6, SOURCE6

ROUTER_ALERT = b"\5\2\0\0"

# Bytes worked out by hand, next to the value of every field.
SAMPLES: list[tuple[Any, str, dict[str, Any]]] = [
    (
        IPv6Extension,
        "11 01 0502000001080000000000000000 7879",
        {
            "next_header": IPProtocol.UDP,
            "hdr_ext_len": 1,
            "options": ROUTER_ALERT + b"\1\x08" + bytes(8),
            "payload": b"xy",
        },
    ),
    (
        IPv6Routing,
        "3c 02 02 01 00000000 20010db8000000000000000000000001 7879",
        {
            "next_header": IPProtocol.IPV6_OPTS,
            "hdr_ext_len": 2,
            "routing_type": 2,
            "segments_left": 1,
            "data": bytes.fromhex("00000000 20010db8000000000000000000000001"),
            "payload": b"xy",
        },
    ),
    (
        IPv6Fragment,
        "11 7f 05cd 12345678 7879",
        {
            "next_header": IPProtocol.UDP,
            "reserved": 0x7F,
            "fragment_offset": 185,
            "reserved2": 2,
            "more_fragments": True,
            "id": 0x12345678,
            "payload": b"xy",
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


def test_a_chain_of_headers_matches_scapy() -> None:
    segments = ["2001:db8::9", "2001:db8::8"]
    transport = ScapyUDP(sport=50000, dport=53, chksum=0) / b"data"
    expected = (
        ScapyIPv6(src=SOURCE6, dst=DESTINATION6)
        / IPv6ExtHdrHopByHop(options=[RouterAlert(), PadN(optdata=b"")])
        / IPv6ExtHdrSegmentRouting(addresses=segments, segleft=1, lastentry=1)
        / IPv6ExtHdrDestOpt(options=[PadN(optdata=bytes(4))])
        / IPv6ExtHdrFragment(offset=0, m=1, id=77)
        / transport
    )
    # The rest of a segment routing header: last entry, flags, tag and addresses.
    routing = b"\1\0\0\0" + b"".join(
        bytes.fromhex(f"20010db8{0:022x}{host:02x}") for host in (9, 8)
    )
    fragment = IPv6Fragment(
        next_header=IPProtocol.UDP,
        more_fragments=True,
        id=77,
        payload=UDP(source=50000, destination=53, payload=b"data"),
    )
    packet = IPv6(
        source=SOURCE6,
        destination=DESTINATION6,
        next_header=IPProtocol.HOPOPT,
        payload=IPv6HopByHop(
            next_header=IPProtocol.IPV6_ROUTE,
            options=ROUTER_ALERT + b"\1\0",
            payload=IPv6Routing(
                next_header=IPProtocol.IPV6_OPTS,
                routing_type=4,
                segments_left=1,
                data=routing,
                payload=IPv6Destination(
                    next_header=IPProtocol.IPV6_FRAG,
                    options=b"\1\4" + bytes(4),
                    payload=fragment,
                ),
            ),
        ),
    )
    assert bytes(packet).hex() == bytes(expected).hex()

    # Reading goes from header to header until the transport layer.
    found = []
    header: Any = IPv6.parse(bytes(packet))
    for cls in (IPv6HopByHop, IPv6Routing, IPv6Destination, IPv6Fragment, UDP):
        found.append(header.next_header)
        header = cls.parse(header.payload)
    assert found == [
        IPProtocol.HOPOPT,
        IPProtocol.IPV6_ROUTE,
        IPProtocol.IPV6_OPTS,
        IPProtocol.IPV6_FRAG,
        IPProtocol.UDP,
    ]
    assert header.payload == b"data"


@pytest.mark.parametrize(
    ("size", "units"), [(0, 0), (1, 0), (6, 0), (7, 1), (14, 1), (15, 2)]
)
def test_options_are_filled_up_to_whole_units(size: int, units: int) -> None:
    header = IPv6Extension(next_header=17, options=b"\7" * size, payload=b"next")

    assert header.hdr_ext_len == units
    assert header.options == (b"\7" * size).ljust(units * 8 + 6, b"\0")
    assert header.payload == b"next"


def test_a_passed_length_wins() -> None:
    header = IPv6Extension(next_header=17, hdr_ext_len=3, options=b"abc", payload=b"d")
    assert bytes(header) == b"\x11\3abcd"
    routing = IPv6Routing(next_header=17, routing_type=0, hdr_ext_len=0, data=b"a")
    assert bytes(routing) == b"\x11\0\0\0a"


def test_replace_swaps_the_parts_of_a_parsed_header() -> None:
    header = IPv6Extension.parse(b"\x11\0" + b"\5\2\0\0\1\0" + b"next")

    assert bytes(header.replace(payload=b"new")) == b"\x11\0\5\2\0\0\1\0new"
    longer = header.replace(options=bytes(7), hdr_ext_len=None)
    assert (longer.hdr_ext_len, longer.payload) == (1, b"next")
    fragment = IPv6Fragment.parse(b"\x11\0\0\1" + bytes(4) + b"next")
    assert bytes(fragment.replace(payload=b"")) == b"\x11\0\0\1" + bytes(4)


def test_a_cut_off_header_has_no_payload() -> None:
    header = IPv6Extension.parse(b"\x11\1" + b"abc")

    assert (header.options, header.payload) == (b"abc", b"")
    assert bytes(header.replace(payload=b"xy")) == b"\x11\1abcxy"


@pytest.mark.parametrize(
    ("field", "value", "bits"),
    [
        ("fragment_offset", 0x1FFF, 0xFFF8),
        ("reserved2", 3, 0x0006),
        ("more_fragments", True, 0x0001),
    ],
)
def test_fragment_fields_do_not_disturb_each_other(
    field: str, value: Any, bits: int
) -> None:
    alone = bytes(IPv6Fragment(next_header=17, **{field: value}))
    assert alone[2:4] == bits.to_bytes(2)

    full = IPv6Fragment.parse(b"\xff" * 8)
    cleared = bytes(full.replace(**{field: type(value)(0)}))
    assert cleared[2:4] == (0xFFFF ^ bits).to_bytes(2)


def test_the_two_names_of_an_options_header() -> None:
    assert IPv6HopByHop is IPv6Destination is IPv6Extension
