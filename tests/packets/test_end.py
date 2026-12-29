"""Where parsed packets end, if more bytes follow them."""

import re
import struct
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from scapy.layers.inet import IP
from scapy.layers.inet import TCP as ScapyTCP
from scapy.layers.l2 import Ether

from pnet.packet import (
    ARP,
    TCP,
    UDP,
    DNSQuery,
    DNSResponse,
    Ethernet,
    IPProtocol,
    IPv4,
    IPv4Option,
    IPv6,
    NDPOption,
    PacketError,
    TCPOption,
    USBPcap,
)
from tests.packets.samples import BUILD, CLASSES, DESTINATION, SOURCE, VALID
from tests.packets.test_parse import hostile

# The types that state where they end. All others keep everything.
STATED = {
    ARP, IPv4, IPv4Option, IPv6, UDP, TCPOption, NDPOption, DNSQuery, DNSResponse,
    USBPcap,
}  # fmt: skip


# One byte after a neighbour discovery message is too short for an option.
fillers = st.binary(min_size=2, max_size=20)


@pytest.mark.parametrize("cls", CLASSES)
@given(data=st.data(), filler=fillers)
def test_bytes_after_a_packet_are_left_out_or_shown(
    cls: Any, data: st.DataObject, filler: bytes
) -> None:
    built = cls(**data.draw(st.fixed_dictionaries(VALID[cls])))
    if cls is ARP:  # lengths of other addresses state another size
        built = built.replace(hw_addr_len=None, proto_addr_len=None)
    if cls is IPv6 and not built.payload:  # 0 stands for an unknown length
        built = built.replace(payload=b"hello")

    padded = cls.parse(bytes(built) + filler)

    if cls in STATED:
        assert (padded, len(padded), hash(padded)) == (built, len(built), hash(built))
        assert repr(padded) == repr(built)
    else:
        assert bytes(padded) == bytes(built) + filler
        assert repr(padded) != repr(built)


def test_the_guide_lists_the_types_that_state_their_end() -> None:
    guide = Path(__file__).parents[2] / "docs/guide.md"
    section = guide.read_text().partition("### Where a packet ends\n")[2]
    table = section.partition("\n#")[0]

    names = re.findall(r"^\| `(\w+)`", table, re.MULTILINE)

    assert sorted(names) == sorted(cls.__name__ for cls in STATED)


def test_an_acknowledgement_in_a_small_frame_equals_the_one_that_was_sent() -> None:
    sent = IP(src=SOURCE, dst=DESTINATION) / ScapyTCP(sport=1, dport=2, flags="A")
    frame = Ethernet.parse(bytes(Ether() / sent).ljust(60, b"\0"))

    packet = IPv4.parse(frame.payload)

    assert len(frame.payload) == 46
    assert len(packet) == packet.total_length == 40
    assert packet == IPv4.parse(bytes(sent))
    assert TCP.parse(packet.payload).payload == b""


def ipv4(total_length: int, header_length: int = 5) -> bytes:
    fields: dict[str, Any] = BUILD[IPv4] | {
        "total_length": total_length,
        "payload": bytes(30),
    }
    return bytes(IPv4(**fields, header_length=header_length))


def usbpcap(header_length: int, data_length: int) -> bytes:
    lengths: dict[str, Any] = {
        "header_length": header_length,
        "data_length": data_length,
    }
    return bytes(USBPcap(**BUILD[USBPcap], **lengths, payload=b"data"))


def option(cls: Any, length: int) -> bytes:
    return bytes(cls(**BUILD[cls] | {"length": length, "data": b"data"}))


# Lengths that end inside the header or after the data.
IMPOSSIBLE = [
    *((IPv4, ipv4(total)) for total in (0, 1, 19, 51, 0xFFFF)),
    # The options go on for 20 bytes more.
    *((IPv4, ipv4(total, 10)) for total in (20, 39, 51)),
    (IPv6, bytes(IPv6(**BUILD[IPv6], payload_length=5, payload=b"data"))),
    *((UDP, struct.pack(">4H", 1, 2, size, 0) + b"data") for size in (0, 7, 13)),
    *((IPv4Option, option(IPv4Option, length)) for length in (0, 1, 7, 255)),
    *((TCPOption, option(TCPOption, length)) for length in (0, 1, 7, 255)),
    *((NDPOption, option(NDPOption, length)) for length in (0, 1, 255)),
    (DNSResponse, bytes(DNSResponse(**BUILD[DNSResponse], data_len=5, data=b"data"))),
    *((USBPcap, usbpcap(*sizes)) for sizes in ((0, 30), (26, 4), (27, 5), (32, 0))),
    (ARP, bytes(ARP(**BUILD[ARP], hw_addr_len=5)) + b"data"),
    (ARP, bytes(ARP(**BUILD[ARP], hw_addr_len=9)) + b"data"),
]


@pytest.mark.parametrize(("cls", "data"), IMPOSSIBLE)
def test_a_length_that_cannot_be_right_does_not_count(cls: Any, data: bytes) -> None:
    assert bytes(cls.parse(data)) == data


@pytest.mark.parametrize("cls", [IPv4Option, TCPOption])
def test_an_option_without_a_length_has_one_byte(cls: Any) -> None:
    for number in (0, 1):
        option = cls.parse(bytes([number]) + b"\2\4\5\xb4")
        assert (bytes(option), option.length, option.data) == (
            bytes([number]),
            None,
            b"",
        )


def test_an_arp_packet_ends_after_larger_addresses() -> None:
    data = bytes(ARP(**BUILD[ARP], hw_addr_len=8)) + b"4 more, padding"

    assert bytes(ARP.parse(data)) == data[:32]


def test_a_large_packet_from_its_own_computer_is_shown_whole() -> None:
    segment = bytes(70000)
    packet = IPv4.parse(ipv4(total_length=0)[:20] + segment)
    assert packet.payload == segment

    fields: dict[str, Any] = BUILD[IPv6] | {
        "next_header": IPProtocol.TCP,
        "payload_length": 0,
    }
    assert IPv6.parse(bytes(IPv6(**fields)) + segment).payload == segment
    assert UDP.parse(struct.pack(">4H", 1, 2, 0, 0) + segment).payload == segment

    # A smaller one gets its length back.
    packet = IPv4.parse(ipv4(total_length=0)).replace(total_length=None)
    assert (packet.total_length, len(packet)) == (50, 50)


@pytest.mark.parametrize("length", [0, 5])
def test_nothing_follows_an_ipv6_packet_that_says_so(length: int) -> None:
    fields: dict[str, Any] = BUILD[IPv6] | {"next_header": IPProtocol.IPV6_NO_NXT}
    packet = IPv6(**fields, payload_length=length)

    parsed = IPv6.parse(bytes(packet) + b"hello, padding")

    assert parsed.payload == b"hello"[:length]
    assert len(parsed) == 40 + length


def test_a_packet_that_was_cut_off_keeps_what_there_is() -> None:
    whole = bytes(IPv4(**BUILD[IPv4], payload=UDP(**BUILD[UDP], payload=b"hello")))

    packet = IPv4.parse(whole[:-2])

    assert (packet.total_length, len(packet)) == (33, 31)
    assert UDP.parse(packet.payload).payload == b"hel"


def test_building_keeps_bytes_after_a_wrong_length() -> None:
    fields: dict[str, Any] = BUILD[UDP] | {"payload": b"hello"}
    datagram = UDP(**fields, length=9)

    assert bytes(datagram)[8:] == b"hello"
    assert UDP.parse(bytes(datagram)).payload == b"h"
    parsed = UDP.parse(bytes(datagram))
    assert parsed.replace(payload=b"hello", length=9) == datagram


@pytest.mark.parametrize("cls", CLASSES)
@given(data=hostile, filler=fillers)
def test_packets_that_look_equal_are_equal(
    cls: Any, data: bytes, filler: bytes
) -> None:
    try:
        first, second = cls.parse(data), cls.parse(data + filler)
    except PacketError:
        return

    # Larger addresses than those of Ethernet and IPv4 are not in any field.
    odd = cls is ARP and (first.hw_addr_len, first.proto_addr_len) != (6, 4)
    if repr(first) == repr(second) and "<malformed>" not in repr(first) and not odd:
        assert first == second
