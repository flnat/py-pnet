import subprocess
import sys
from array import array
from collections.abc import Callable
from ipaddress import IPv4Address

import pytest
from hypothesis import given
from hypothesis import strategies as st
from scapy.layers.inet import IP
from scapy.layers.inet import TCP as ScapyTCP
from scapy.layers.l2 import Ether

from py_pnet.packet import (
    TCP,
    Ethernet,
    EtherType,
    IPProtocol,
    IPv4,
    IPv4Flags,
    IPv4Option,
    IPv4OptionNumber,
    MACAddress,
    PacketError,
    TCPFlags,
    TCPOption,
    TCPOptionNumber,
)
from tests.packets.frames import FRAME, IPV4_HEADER, PACKET, PAYLOAD, SEGMENT

type Packet = Ethernet | IPv4 | IPv4Option | TCP | TCPOption

MINIMUM_SIZES: list[tuple[Callable[[bytes], Packet], int]] = [
    (Ethernet.parse, 14),
    (IPv4.parse, 20),
    (IPv4Option.parse, 1),
    (TCP.parse, 20),
    (TCPOption.parse, 1),
]
FIELDS: dict[str, list[str]] = {
    "Ethernet": ["destination", "source", "ethertype", "payload"],
    "IPv4": [
        "version", "header_length", "dscp", "ecn", "total_length", "identification",
        "flags", "fragment_offset", "ttl", "next_level_protocol", "checksum",
        "source", "destination", "options", "payload",
    ],
    "IPv4Option": ["copied", "class_", "number", "length", "data"],
    "TCP": [
        "source", "destination", "sequence", "acknowledgement", "data_offset",
        "reserved", "flags", "window", "checksum", "urgent_ptr", "options", "payload",
    ],
    "TCPOption": ["number", "length", "data"],
}  # fmt: skip


def test_reads_every_ethernet_field() -> None:
    frame = Ethernet.parse(FRAME)

    assert frame.destination == MACAddress("00:1b:44:11:3a:b7")
    assert frame.source == MACAddress("3c:52:82:aa:bb:cc")
    assert frame.ethertype == EtherType.IPV4
    assert frame.payload == PACKET


def test_reads_every_ipv4_field() -> None:
    packet = IPv4.parse(PACKET)

    assert packet.version == 4
    assert packet.header_length == 6
    assert packet.dscp == 46
    assert packet.ecn == 1
    assert packet.total_length == 69
    assert packet.identification == 0x1C46
    assert packet.flags == IPv4Flags.DONT_FRAGMENT
    assert packet.fragment_offset == 0
    assert packet.ttl == 64
    assert packet.next_level_protocol == IPProtocol.TCP
    assert packet.checksum == 0x1E4C
    assert packet.source == IPv4Address("192.168.1.10")
    assert packet.destination == IPv4Address("93.184.216.34")
    assert packet.payload == SEGMENT


def test_reads_ipv4_fragment_position() -> None:
    fragment = bytearray(PACKET)
    fragment[6:8] = b"\x20\xb9"

    packet = IPv4.parse(fragment)

    assert packet.flags == IPv4Flags.MORE_FRAGMENTS
    assert packet.fragment_offset == 185


def test_reads_ipv4_options() -> None:
    (option,) = IPv4.parse(PACKET).options

    assert option.copied is True
    assert option.class_ == 0
    assert option.number == IPv4OptionNumber.RTRALT
    assert option.length == 4
    assert option.data == b"\x00\x00"
    assert bytes(option) == b"\x94\x04\x00\x00"


def test_reads_every_tcp_field() -> None:
    segment = TCP.parse(SEGMENT)

    assert segment.source == 50000
    assert segment.destination == 443
    assert segment.sequence == 0x11223344
    assert segment.acknowledgement == 0x55667788
    assert segment.data_offset == 10
    assert segment.reserved == 0
    assert segment.flags == TCPFlags.SYN | TCPFlags.ACK
    assert segment.window == 0xFFFE
    assert segment.checksum == 0xABCD
    assert segment.urgent_ptr == 7
    assert segment.payload == PAYLOAD


def test_reads_tcp_options_in_order() -> None:
    options = TCP.parse(SEGMENT).options

    assert [(o.number, o.length, o.data) for o in options] == [
        (TCPOptionNumber.MSS, 4, b"\x05\xb4"),
        (TCPOptionNumber.NOP, None, b""),
        (TCPOptionNumber.WSCALE, 3, b"\x07"),
        (TCPOptionNumber.NOP, None, b""),
        (TCPOptionNumber.NOP, None, b""),
        (TCPOptionNumber.TIMESTAMPS, 10, b"\x00\x00\x00\x01\x00\x00\x00\x02"),
    ]
    assert b"".join(map(bytes, options)) == SEGMENT[20:40]


def test_agrees_with_scapy() -> None:
    frame = Ethernet.parse(FRAME)
    packet = IPv4.parse(frame.payload)
    segment = TCP.parse(packet.payload)
    expected = Ether(FRAME)

    assert str(frame.source) == expected.src
    assert str(packet.destination) == expected[IP].dst
    assert packet.total_length == expected[IP].len
    assert segment.sequence == expected[ScapyTCP].seq
    assert segment.window == expected[ScapyTCP].window


def test_ipv4_payload_excludes_ethernet_padding() -> None:
    padded = PACKET + bytes(18)

    assert IPv4.parse(padded).payload == SEGMENT
    assert bytes(IPv4.parse(padded)) == padded


@pytest.mark.parametrize(("parse", "minimum"), MINIMUM_SIZES)
def test_rejects_every_truncated_header(
    parse: Callable[[bytes], Packet], minimum: int
) -> None:
    for size in range(minimum):
        with pytest.raises(PacketError, match=f"at least {minimum} bytes, got {size}"):
            parse(FRAME[:size])

    assert len(parse(FRAME[:minimum])) == minimum


@pytest.mark.parametrize("buffer", [bytes, bytearray, memoryview])
def test_accepts_any_byte_buffer(buffer: Callable[[bytes], bytes]) -> None:
    assert bytes(TCP.parse(buffer(SEGMENT))) == SEGMENT


@pytest.mark.parametrize("value", ["text", None, 20, [0] * 20, array("H", [0] * 20)])
def test_rejects_other_types(value: object) -> None:
    with pytest.raises(TypeError):
        TCP.parse(value)  # type: ignore[arg-type]


def test_keeps_its_own_copy() -> None:
    buffer = bytearray(PACKET)
    packet = IPv4.parse(buffer)
    options = packet.options

    buffer[:] = bytes(len(buffer))

    assert bytes(packet) == PACKET
    assert bytes(options[0]) == b"\x94\x04\x00\x00"


def test_packet_error_is_a_value_error() -> None:
    assert issubclass(PacketError, ValueError)
    assert str(PacketError("reason")) == "reason"


def test_repr_shows_the_fields() -> None:
    assert repr(TCPOption.parse(b"\x02\x04\x05\xb4")) == (
        "TCPOption(number=2, length=4, data=b'\\x05\\xb4')"
    )
    assert "source=IPv4Address('192.168.1.10')" in repr(IPv4.parse(PACKET))


# Headers with plausible lengths reach deeper than uniformly random bytes.
hostile = st.binary(max_size=120) | st.builds(
    lambda head, position, value, tail: (
        head[:position] + bytes([value]) + head[position + 1 :] + tail
    ),
    st.sampled_from([FRAME, PACKET, SEGMENT, IPV4_HEADER]),
    st.integers(0, 40),
    st.integers(0, 255),
    st.binary(max_size=8),
)


@pytest.mark.parametrize("parse", [parse for parse, _ in MINIMUM_SIZES])
@given(data=hostile)
def test_hostile_bytes_give_a_value_or_packet_error(
    parse: Callable[[bytes], Packet], data: bytes
) -> None:
    try:
        packet = parse(data)
    except PacketError:
        return

    assert bytes(packet) == data
    repr(packet)
    for field in FIELDS[type(packet).__name__]:
        try:
            getattr(packet, field)
        except PacketError:
            pass


def test_hostile_bytes_leave_stderr_empty() -> None:
    script = """
import random
from py_pnet.packet import TCP, Ethernet, IPv4, IPv4Option, PacketError, TCPOption
random.seed(1)
for _ in range(20_000):
    data = random.randbytes(random.randrange(80))
    for cls in (Ethernet, IPv4, IPv4Option, TCP, TCPOption):
        try:
            repr(cls.parse(data))
        except PacketError:
            pass
"""
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=60
    )

    assert (result.returncode, result.stderr) == (0, "")
