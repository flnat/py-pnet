"""Capture headers, tunnels, flow control, DHCP and ICMPv6 echo messages."""

import struct
from ipaddress import IPv4Address
from typing import Any

import pytest
from scapy.layers.dhcp import BOOTP
from scapy.layers.dhcp import DHCP as DHCPOptions
from scapy.layers.inet6 import ICMPv6EchoReply as ScapyEchoReply
from scapy.layers.inet6 import ICMPv6EchoRequest as ScapyEchoRequest
from scapy.layers.inet6 import IPv6 as ScapyIPv6
from scapy.layers.l2 import CookedLinux, CookedLinuxV2
from scapy.layers.usb import USBpcap as ScapyUSBPcap
from scapy.layers.vxlan import VXLAN as ScapyVXLAN

from pnet.packet import (
    DHCP,
    SLL,
    SLL2,
    VXLAN,
    ARPHardwareType,
    DHCPHardwareType,
    DHCPOperation,
    EtherType,
    FlowControl,
    FlowControlOpcode,
    ICMPv6EchoCode,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    ICMPv6Type,
    MACAddress,
    PacketError,
    USBPcap,
)
from tests.packets.samples import BUILD, DESTINATION6, SOURCE6

ADDRESS = b"\2\0\0\0\0\1"

# Bytes worked out by hand, next to the value of every field.
SAMPLES: list[tuple[Any, str, dict[str, Any]]] = [
    (
        ICMPv6EchoRequest,
        "80 00 abcd 1234 0007 7879",
        {
            "icmpv6_type": ICMPv6Type.ECHO_REQUEST,
            "icmpv6_code": ICMPv6EchoCode.NO_CODE,
            "checksum": 0xABCD,
            "identifier": 0x1234,
            "sequence_number": 7,
            "payload": b"xy",
        },
    ),
    (
        ICMPv6EchoReply,
        "81 00 abcd 1234 0007 7879",
        {
            "icmpv6_type": ICMPv6Type.ECHO_REPLY,
            "icmpv6_code": ICMPv6EchoCode.NO_CODE,
            "checksum": 0xABCD,
            "identifier": 0x1234,
            "sequence_number": 7,
            "payload": b"xy",
        },
    ),
    (
        VXLAN,
        "08 010203 123456 07 7879",
        {
            "flags": 8,
            "reserved1": 0x010203,
            "vni": 0x123456,
            "reserved2": 7,
            "payload": b"xy",
        },
    ),
    (
        FlowControl,
        "0001 1234 0000",
        {"command": FlowControlOpcode.PAUSE, "quanta": 0x1234, "payload": b"\0\0"},
    ),
    (
        SLL,
        "0004 0001 0006 0200000000010000 0800 7879",
        {
            "packet_type": 4,
            "link_layer_address_type": ARPHardwareType.ETHERNET,
            "link_layer_address_len": 6,
            "link_layer_address": ADDRESS,
            "protocol": EtherType.IPV4,
            "payload": b"xy",
        },
    ),
    (
        SLL2,
        "86dd 1234 00000003 0001 04 06 0200000000010000 7879",
        {
            "protocol_type": EtherType.IPV6,
            "reserved": 0x1234,
            "interface_index": 3,
            "arphrd_type": ARPHardwareType.ETHERNET,
            "packet_type": 4,
            "link_layer_address_length": 6,
            "link_layer_address": ADDRESS,
            "payload": b"xy",
        },
    ),
    (
        USBPcap,  # little-endian
        "1c00 0807060504030201 040000c0 0b00 03 0100 0200 a5 02 02000000 01 7879",
        {
            "header_length": 28,
            "irp_id": 0x0102030405060708,
            "status": 0xC0000004,
            "function": 11,
            "reserved_info": 1,
            "pdo_to_fdo": True,
            "bus": 1,
            "device": 2,
            "direction": True,
            "reserved_endpoint": 2,
            "endpoint": 5,
            "transfer": 2,
            "data_length": 2,
            "header_payload": b"\1",
            "payload": b"xy",
        },
    ),
    (
        DHCP,
        "02 01 06 03 12345678 0004 8000 c0000201 c0000202 c0000203 c0000204"
        "020000000001 00000000000000000001"
        + b"server".ljust(64, b"\0").hex()
        + b"file".ljust(128, b"\0").hex()
        + "63825363 ff",
        {
            "op": DHCPOperation.REPLY,
            "htype": DHCPHardwareType.ETHERNET,
            "hlen": 6,
            "hops": 3,
            "xid": 0x12345678,
            "secs": 4,
            "flags": 0x8000,
            "ciaddr": IPv4Address("192.0.2.1"),
            "yiaddr": IPv4Address("192.0.2.2"),
            "siaddr": IPv4Address("192.0.2.3"),
            "giaddr": IPv4Address("192.0.2.4"),
            "chaddr": MACAddress(ADDRESS),
            "chaddr_pad": bytes(9) + b"\1",
            "sname": b"server".ljust(64, b"\0"),
            "file": b"file".ljust(128, b"\0"),
            "options": b"\x63\x82\x53\x63\xff",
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


@pytest.mark.parametrize(
    ("packet", "expected"),
    [
        (VXLAN(vni=5, payload=b"frame"), ScapyVXLAN(vni=5) / b"frame"),
        (
            SLL(link_layer_address=ADDRESS, protocol=0x800, payload=b"data"),
            CookedLinux(
                lladdrtype=1, lladdrlen=6, src=ADDRESS + b"\0\0", proto=0x800,
            ) / b"data",
        ),
        (
            SLL2(
                link_layer_address=ADDRESS,
                protocol_type=0x800,
                interface_index=3,
                payload=b"data",
            ),
            CookedLinuxV2(
                ifindex=3, lladdrtype=1, pkttype=0, lladdrlen=6,
                src=ADDRESS + b"\0\0", proto=0x800,
            ) / b"data",
        ),
        (
            USBPcap(**BUILD[USBPcap], irp_id=7, payload=b"data"),
            ScapyUSBPcap(
                headerLen=27, irpId=7, function=9, bus=1, device=2, endpoint=1,
                transfer=3, dataLength=4,
            ) / b"data",
        ),
        (
            DHCP(
                op=DHCPOperation.REQUEST,
                chaddr="02:00:00:00:00:01",
                xid=7,
                flags=0x8000,
                options=bytes.fromhex("63825363 350101 ff"),
            ),
            BOOTP(chaddr=ADDRESS, xid=7, flags=0x8000)
            / DHCPOptions(options=[("message-type", "discover"), "end"]),
        ),
    ],
)  # fmt: skip
def test_defaults_match_scapy(packet: Any, expected: Any) -> None:
    assert bytes(packet).hex() == bytes(expected).hex()


@pytest.mark.parametrize("payload", [b"", b"odd", b"even"])
@pytest.mark.parametrize(
    ("cls", "scapy"),
    [(ICMPv6EchoRequest, ScapyEchoRequest), (ICMPv6EchoReply, ScapyEchoReply)],
)
def test_icmpv6_echo_checksum_matches_scapy(
    cls: Any, scapy: Any, payload: bytes
) -> None:
    message = cls(identifier=5, sequence_number=9, payload=payload)
    expected = ScapyIPv6(src=SOURCE6, dst=DESTINATION6) / scapy(
        id=5, seq=9, data=payload
    )

    assert message.checksum == 0
    checked = message.with_checksum(SOURCE6, DESTINATION6)
    assert bytes(checked) == bytes(expected)[40:]
    assert checked.replace(checksum=1).replace(payload=b"x").checksum == 1
    assert checked.replace(checksum=1).replace(checksum=None) == checked


@pytest.mark.parametrize(
    ("cls", "length"),
    [(SLL, "link_layer_address_len"), (SLL2, "link_layer_address_length")],
)
def test_cooked_captures_count_the_bytes_of_the_address(cls: Any, length: str) -> None:
    packet = cls(**BUILD[cls])
    assert getattr(packet, length) == 6

    # A shorter address leaves nothing of the longer one behind.
    shorter = packet.replace(link_layer_address=b"ab")
    assert (getattr(shorter, length), shorter.link_layer_address) == (2, b"ab")
    assert b"ab" + bytes(6) in bytes(shorter)
    assert cls(**BUILD[cls] | {"link_layer_address": MACAddress(ADDRESS)}) == packet

    # InfiniBand addresses have 20 bytes, of which the header holds 8.
    long = cls.parse(bytes(packet.replace(**{length: 20})))
    assert (getattr(long, length), long.link_layer_address) == (20, ADDRESS + b"\0\0")
    assert getattr(long.replace(link_layer_address=b"12345678"), length) == 20
    with pytest.raises(PacketError, match=f"must have exactly 8 bytes to fit {length}"):
        long.replace(link_layer_address=b"ab")
    assert getattr(long.replace(**{length: None}), length) == 8
    new = {"link_layer_address": b"ab", length: None}
    assert getattr(long.replace(**new), length) == 2


def test_usbpcap_lengths_follow_the_parts() -> None:
    packet = USBPcap(**BUILD[USBPcap], header_payload=b"\0", payload=b"data")
    assert (packet.header_length, packet.data_length) == (28, 4)

    longer = packet.replace(header_payload=bytes(12), payload=b"longer")
    assert (longer.header_length, longer.data_length) == (39, 6)
    assert (longer.header_payload, longer.payload) == (bytes(12), b"longer")

    parsed = USBPcap.parse(bytes(packet) + b"rest")
    assert parsed.payload == b"data"
    assert bytes(parsed.replace(payload=b"new")).endswith(b"\0new")


@pytest.mark.parametrize("length", [0, 26])
def test_usbpcap_with_an_impossible_header_length(length: int) -> None:
    data = struct.pack("<H", length) + bytes(21) + b"\4\0\0\0" + b"datarest"
    packet = USBPcap.parse(data)

    assert packet.data_length == 4
    for field in ("header_payload", "payload"):
        with pytest.raises(PacketError, match=rf"USBPcap\.{field} is malformed"):
            getattr(packet, field)
    assert bytes(packet.replace()) == data
    fixed = packet.replace(header_length=None)
    assert (fixed.header_length, fixed.payload) == (27, b"data")


def test_dhcp_fills_up_its_names() -> None:
    message = DHCP(**BUILD[DHCP], sname=b"server", file=b"file", chaddr_pad=b"\1")

    assert len(message) == 236
    assert message.sname == b"server" + bytes(58)
    assert message.file == b"file" + bytes(124)
    assert message.chaddr_pad == b"\1" + bytes(9)
    assert message.replace(sname=b"") == DHCP(
        **BUILD[DHCP], file=b"file", chaddr_pad=b"\1"
    )
