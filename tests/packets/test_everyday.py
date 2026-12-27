"""The packet types beside Ethernet, IPv4 and TCP, against known bytes and scapy."""

from ipaddress import IPv4Address, IPv6Address
from typing import Any

import pytest
from scapy.layers.inet import ICMP as ScapyICMP
from scapy.layers.inet import IP, in4_chksum
from scapy.layers.inet import UDP as ScapyUDP
from scapy.layers.inet6 import ICMPv6EchoRequest
from scapy.layers.inet6 import IPv6 as ScapyIPv6
from scapy.layers.l2 import ARP as ScapyARP
from scapy.layers.l2 import Dot1Q, Ether

from pnet.packet import (
    ARP,
    ICMP,
    TCP,
    UDP,
    VLAN,
    ARPHardwareType,
    ARPOperation,
    ClassOfService,
    Ethernet,
    EtherType,
    ICMPDestinationUnreachable,
    ICMPDestinationUnreachableCode,
    ICMPEchoCode,
    ICMPEchoReply,
    ICMPEchoRequest,
    ICMPTimeExceeded,
    ICMPTimeExceededCode,
    ICMPType,
    ICMPv6,
    ICMPv6Type,
    IPProtocol,
    IPv6,
    MACAddress,
    PacketError,
)
from tests.packets.samples import BUILD, DESTINATION, DESTINATION6, SOURCE, SOURCE6

# Bytes worked out by hand, next to the value of every field.
SAMPLES: list[tuple[Any, str, dict[str, Any]]] = [
    (
        VLAN,
        "b064 0806 7879",
        {
            "priority_code_point": ClassOfService.VO,
            "drop_eligible_indicator": True,
            "vlan_identifier": 100,
            "ethertype": EtherType.ARP,
            "payload": b"xy",
        },
    ),
    (
        ARP,
        "0001 0800 06 04 0002 020000000001 c0000201 020000000002 c6336407",
        {
            "hardware_type": ARPHardwareType.ETHERNET,
            "protocol_type": EtherType.IPV4,
            "hw_addr_len": 6,
            "proto_addr_len": 4,
            "operation": ARPOperation.REPLY,
            "sender_hw_addr": MACAddress("02:00:00:00:00:01"),
            "sender_proto_addr": IPv4Address("192.0.2.1"),
            "target_hw_addr": MACAddress("02:00:00:00:00:02"),
            "target_proto_addr": IPv4Address("198.51.100.7"),
        },
    ),
    (
        IPv6,
        "6b912345 0002 11 07"
        "20010db8000000000000000000000001 20010db8000000000000000000000002 7879",
        {
            "version": 6,
            "traffic_class": 0xB9,
            "flow_label": 0x12345,
            "payload_length": 2,
            "next_header": IPProtocol.UDP,
            "hop_limit": 7,
            "source": IPv6Address("2001:db8::1"),
            "destination": IPv6Address("2001:db8::2"),
            "payload": b"xy",
        },
    ),
    (
        UDP,
        "c350 0035 000a abcd 7879",
        {
            "source": 50000,
            "destination": 53,
            "length": 10,
            "checksum": 0xABCD,
            "payload": b"xy",
        },
    ),
    (
        ICMP,
        "0d 01 abcd 7879",
        {
            "icmp_type": ICMPType.TIMESTAMP,
            "icmp_code": 1,
            "checksum": 0xABCD,
            "payload": b"xy",
        },
    ),
    (
        ICMPEchoRequest,
        "08 00 abcd 1234 0007 7879",
        {
            "icmp_type": ICMPType.ECHO_REQUEST,
            "icmp_code": ICMPEchoCode.NO_CODE,
            "checksum": 0xABCD,
            "identifier": 0x1234,
            "sequence_number": 7,
            "payload": b"xy",
        },
    ),
    (
        ICMPEchoReply,
        "00 00 abcd 1234 0007 7879",
        {
            "icmp_type": ICMPType.ECHO_REPLY,
            "icmp_code": ICMPEchoCode.NO_CODE,
            "checksum": 0xABCD,
            "identifier": 0x1234,
            "sequence_number": 7,
            "payload": b"xy",
        },
    ),
    (
        ICMPDestinationUnreachable,
        "03 04 abcd 1234 05dc 7879",
        {
            "icmp_type": ICMPType.DESTINATION_UNREACHABLE,
            "icmp_code": (
                ICMPDestinationUnreachableCode.FRAGMENTATION_REQUIRED_AND_DF_FLAG_SET
            ),
            "checksum": 0xABCD,
            "unused": 0x1234,
            "next_hop_mtu": 1500,
            "payload": b"xy",
        },
    ),
    (
        ICMPTimeExceeded,
        "0b 01 abcd 12345678 7879",
        {
            "icmp_type": ICMPType.TIME_EXCEEDED,
            "icmp_code": ICMPTimeExceededCode.FRAGMENT_REASSEMBLY_TIME_EXCEEDED,
            "checksum": 0xABCD,
            "unused": 0x12345678,
            "payload": b"xy",
        },
    ),
    (
        ICMPv6,
        "80 01 abcd 7879",
        {
            "icmpv6_type": ICMPv6Type.ECHO_REQUEST,
            "icmpv6_code": 1,
            "checksum": 0xABCD,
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


def test_arp_request_matches_scapy() -> None:
    frame = Ethernet(
        destination="ff:ff:ff:ff:ff:ff",
        source="02:00:00:00:00:01",
        ethertype=EtherType.VLAN,
        payload=VLAN(
            vlan_identifier=100,
            ethertype=EtherType.ARP,
            payload=ARP(**BUILD[ARP]),
        ),
    )
    expected = (
        Ether(dst="ff:ff:ff:ff:ff:ff", src="02:00:00:00:00:01")
        / Dot1Q(vlan=100)
        / ScapyARP(
            op="who-has", hwsrc="02:00:00:00:00:01", psrc=SOURCE, pdst=DESTINATION
        )
    )

    assert bytes(frame) == bytes(expected)


def test_ipv6_defaults_match_scapy() -> None:
    packet = IPv6(**BUILD[IPv6], payload=b"hello")

    assert bytes(packet) == bytes(
        ScapyIPv6(src=SOURCE6, dst=DESTINATION6, nh=17, hlim=64) / b"hello"
    )
    assert packet.replace(payload=b"longer one").payload_length == 10


def test_ipv6_payload_ends_at_its_length() -> None:
    data = bytes(IPv6(**BUILD[IPv6], payload=b"hello")) + b"padding"

    assert IPv6.parse(data).payload == b"hello"
    assert bytes(IPv6.parse(data).replace(hop_limit=1)).endswith(b"hellopadding")


@pytest.mark.parametrize("payload", [b"", b"odd", b"even"])
@pytest.mark.parametrize(
    ("cls", "fields", "scapy"),
    [
        (ICMP, {"icmp_type": 8}, {"type": 8}),
        (ICMPEchoRequest, {"identifier": 5, "sequence_number": 9},
         {"type": 8, "id": 5, "seq": 9}),
        (ICMPEchoReply, {"identifier": 5, "sequence_number": 9},
         {"type": 0, "id": 5, "seq": 9}),
        (ICMPDestinationUnreachable, {"icmp_code": 4, "next_hop_mtu": 1280},
         {"type": 3, "code": 4, "nexthopmtu": 1280}),
        (ICMPTimeExceeded, {}, {"type": 11}),
    ],
)  # fmt: skip
def test_icmp_checksum_matches_scapy(
    cls: Any, fields: dict[str, int], scapy: dict[str, int], payload: bytes
) -> None:
    expected = bytes(ScapyICMP(**scapy) / payload)
    if cls is ICMP:  # everything after the checksum is its payload
        payload = expected[4:]
    message = cls(**fields, payload=payload)

    assert bytes(message) == expected
    assert message.replace(checksum=1).replace(payload=b"").checksum == 1
    assert message.replace(payload=b"xy") == cls(**fields, payload=b"xy")


@pytest.mark.parametrize("payload", [b"", b"odd", b"even"])
def test_udp_checksum_matches_scapy(payload: bytes) -> None:
    datagram = UDP(source=50000, destination=53, payload=payload)
    transport = ScapyUDP(sport=50000, dport=53) / payload

    assert (datagram.length, datagram.checksum) == (8 + len(payload), 0)
    assert (
        bytes(datagram.with_checksum(SOURCE, DESTINATION))
        == bytes(IP(src=SOURCE, dst=DESTINATION) / transport)[20:]
    )
    assert (
        bytes(datagram.with_checksum(SOURCE6, DESTINATION6))
        == bytes(ScapyIPv6(src=SOURCE6, dst=DESTINATION6) / transport)[40:]
    )


def test_udp_checksum_of_zero_is_sent_as_ones() -> None:
    def udp(payload: bytes) -> UDP:
        datagram = UDP(source=1, destination=2, payload=payload)
        return datagram.with_checksum(SOURCE, DESTINATION)

    # Adding the checksum to the data makes the sum come out as zero.
    payload = udp(b"\0\0").checksum.to_bytes(2)
    expected = IP(src=SOURCE, dst=DESTINATION) / ScapyUDP(sport=1, dport=2) / payload

    assert udp(payload).checksum == 0xFFFF
    assert bytes(udp(payload)) == bytes(expected)[20:]


@pytest.mark.parametrize("payload", [b"", b"odd", b"even"])
@pytest.mark.parametrize("addresses", [(SOURCE, DESTINATION), (SOURCE6, DESTINATION6)])
def test_udp_checksum_leaves_out_bytes_beyond_the_length(
    payload: bytes, addresses: tuple[str, str]
) -> None:
    datagram = UDP(source=50000, destination=53, payload=payload)
    expected = datagram.with_checksum(*addresses)

    padded = UDP.parse(bytes(datagram) + b"padding").with_checksum(*addresses)

    assert padded.checksum == expected.checksum
    assert bytes(padded) == bytes(expected) + b"padding"


@pytest.mark.parametrize("length", [0, 7, 14, 0xFFFF])
def test_udp_checksum_covers_everything_if_the_length_is_wrong(length: int) -> None:
    datagram = UDP(source=50000, destination=53, length=length, payload=b"hello")
    segment = bytes(datagram.with_checksum(SOURCE, DESTINATION))

    assert in4_chksum(17, IP(src=SOURCE, dst=DESTINATION), segment) == 0


def test_icmpv6_checksum_matches_scapy() -> None:
    message = ICMPv6(icmpv6_type=ICMPv6Type.ECHO_REQUEST, payload=b"\0\5\0\x09hey")
    expected = ScapyIPv6(src=SOURCE6, dst=DESTINATION6) / ICMPv6EchoRequest(
        id=5, seq=9, data=b"hey"
    )

    assert message.checksum == 0
    checked = message.with_checksum(SOURCE6, IPv6Address(DESTINATION6))
    assert bytes(checked) == bytes(expected)[40:]
    assert checked.replace(payload=b"") == ICMPv6(icmpv6_type=128).with_checksum(
        SOURCE6, DESTINATION6
    )


@pytest.mark.parametrize("cls", [UDP, ICMPv6])
def test_checksum_addresses_must_have_one_version(cls: Any) -> None:
    with pytest.raises(PacketError, match="same IP version"):
        cls(**BUILD[cls]).with_checksum(IPv4Address(SOURCE), IPv6Address(SOURCE6))


def test_icmpv6_needs_ipv6_addresses() -> None:
    with pytest.raises(PacketError, match="needs IPv6 addresses"):
        ICMPv6(icmpv6_type=128).with_checksum(SOURCE, DESTINATION)


@pytest.mark.parametrize("cls", [TCP, UDP, ICMPv6])
def test_computing_a_checksum_without_addresses_names_with_checksum(cls: Any) -> None:
    packet = cls(**BUILD[cls]).with_checksum(SOURCE6, DESTINATION6)
    parsed = cls.parse(bytes(packet))

    with pytest.raises(PacketError, match=rf"{cls.__name__}\.checksum .*with_checksum"):
        parsed.replace(payload=b"x", checksum=None)
    with pytest.raises(PacketError, match="with_checksum"):
        cls(**BUILD[cls], checksum=None)
    # These know the addresses, or leave the checksum open without asking.
    assert packet.replace(checksum=1).replace(checksum=None) == packet
    assert parsed.replace(payload=b"").checksum == packet.checksum
    assert cls(**BUILD[cls]).replace(payload=b"x").checksum == 0
