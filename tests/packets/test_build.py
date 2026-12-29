import random
import re
from collections.abc import Callable
from ipaddress import IPv4Address, IPv6Address
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from scapy.layers.inet import IP, IPOption
from scapy.layers.inet import TCP as ScapyTCP
from scapy.layers.inet6 import IPv6 as ScapyIPv6
from scapy.layers.l2 import Ether

from pnet.packet import (
    ARP,
    DHCP,
    DNS,
    GRE,
    ICMP,
    SLL,
    SLL2,
    TCP,
    UDP,
    VLAN,
    VXLAN,
    DNSQuery,
    DNSResponse,
    Ethernet,
    EtherType,
    FlowControl,
    ICMPDestinationUnreachable,
    ICMPEchoReply,
    ICMPEchoRequest,
    ICMPTimeExceeded,
    ICMPv6,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    ICMPv6NeighborAdvert,
    ICMPv6NeighborSolicit,
    ICMPv6Redirect,
    ICMPv6RouterAdvert,
    ICMPv6RouterSolicit,
    IPProtocol,
    IPv4,
    IPv4Flags,
    IPv4Option,
    IPv4OptionNumber,
    IPv6,
    IPv6Extension,
    IPv6Fragment,
    IPv6Routing,
    MACAddress,
    NDPOption,
    PacketError,
    TCPFlags,
    TCPOption,
    TCPOptionNumber,
    USBPcap,
)
from tests.packets.frames import (
    FRAME,
    IPV4_HEADER,
    PACKET,
    PAYLOAD,
    SEGMENT,
    TCP_HEADER,
)
from tests.packets.samples import BUILD, CLASSES, DESTINATION, FIELDS, SOURCE, VALID
from tests.packets.test_parse import hostile

COMPUTED = {
    "header_length", "total_length", "data_offset", "length", "payload_length",
    "hw_addr_len", "proto_addr_len", "checksum", "link_layer_address_len",
    "link_layer_address_length", "data_length", "hlen", "hdr_ext_len",
    "query_count", "response_count", "authority_rr_count", "additional_rr_count",
    "data_len",
}  # fmt: skip

# None removes these from the packet.
OPTIONAL = {(GRE, "key"), (GRE, "sequence")}
# These may be passed as text.
TEXT = (IPv4Address, IPv6Address, MACAddress, str)


def tcp(**fields: Any) -> TCP:
    return TCP(**(BUILD[TCP] | fields))


def ipv4(**fields: Any) -> IPv4:
    return IPv4(**(BUILD[IPv4] | fields))


def values(packet: Any) -> dict[str, Any]:
    return {name: getattr(packet, name) for name in FIELDS[type(packet).__name__]}


# Building


def test_builds_the_hand_assembled_frame() -> None:
    segment = TCP(
        source=50000,
        destination=443,
        sequence=0x11223344,
        acknowledgement=0x55667788,
        flags=TCPFlags.SYN | TCPFlags.ACK,
        window=0xFFFE,
        checksum=0xABCD,
        urgent_ptr=7,
        options=[
            TCPOption(number=TCPOptionNumber.MSS, data=b"\x05\xb4"),
            TCPOption(number=TCPOptionNumber.NOP),
            TCPOption(number=TCPOptionNumber.WSCALE, data=b"\x07"),
            TCPOption(number=TCPOptionNumber.NOP),
            TCPOption(number=TCPOptionNumber.NOP),
            TCPOption(number=TCPOptionNumber.TIMESTAMPS, data=b"\0\0\0\1\0\0\0\2"),
        ],
        payload=PAYLOAD,
    )
    packet = IPv4(
        dscp=46,
        ecn=1,
        identification=0x1C46,
        flags=IPv4Flags.DONT_FRAGMENT,
        next_level_protocol=IPProtocol.TCP,
        source="192.168.1.10",
        destination=IPv4Address("93.184.216.34"),
        options=[IPv4Option(copied=True, number=IPv4OptionNumber.RTRALT, data=b"\0\0")],
        payload=segment,
    )
    frame = Ethernet(
        destination=MACAddress("00:1b:44:11:3a:b7"),
        source="3c:52:82:aa:bb:cc",
        ethertype=EtherType.IPV4,
        payload=packet,
    )

    assert bytes(frame) == FRAME


def test_omitted_fields_get_the_documented_defaults() -> None:
    assert values(ipv4()) == {
        "version": 4, "header_length": 5, "dscp": 0, "ecn": 0, "total_length": 20,
        "identification": 0, "flags": 0, "fragment_offset": 0, "ttl": 64,
        "next_level_protocol": 6, "checksum": 0x8EA8,
        "source": IPv4Address(SOURCE), "destination": IPv4Address(DESTINATION),
        "options": (), "payload": b"",
    }  # fmt: skip
    assert values(tcp()) == {
        "source": 50000, "destination": 443, "sequence": 0, "acknowledgement": 0,
        "data_offset": 5, "reserved": 0, "flags": 0, "window": 0, "checksum": 0,
        "urgent_ptr": 0, "options": (), "payload": b"",
    }  # fmt: skip
    assert Ethernet(**BUILD[Ethernet]).payload == b""


@pytest.mark.parametrize("cls", CLASSES)
def test_required_fields_are_required(cls: Any) -> None:
    for name in BUILD[cls]:
        with pytest.raises(TypeError, match=name):
            cls(**{key: value for key, value in BUILD[cls].items() if key != name})


def test_options_are_padded_to_whole_words() -> None:
    segment = tcp(options=[TCPOption(number=TCPOptionNumber.WSCALE, data=b"\x07")])

    assert bytes(segment)[20:] == b"\x03\x03\x07\x00"
    assert segment.data_offset == 6


def test_a_thousand_random_frames_match_scapy() -> None:
    rng = random.Random(2)
    for _ in range(1000):
        mss, payload = rng.randrange(1 << 16), rng.randbytes(rng.randrange(60))
        with_options = rng.random() < 0.5
        source = str(IPv4Address(rng.getrandbits(32)))
        destination = str(IPv4Address(rng.getrandbits(32)))
        ip = {
            "ttl": rng.getrandbits(8), "identification": rng.getrandbits(16),
            "flags": rng.getrandbits(3), "fragment_offset": rng.getrandbits(13),
            "dscp": rng.getrandbits(6), "ecn": rng.getrandbits(2),
        }  # fmt: skip
        segment = {
            "source": rng.getrandbits(16), "destination": rng.getrandbits(16),
            "sequence": rng.getrandbits(32), "acknowledgement": rng.getrandbits(32),
            "flags": rng.getrandbits(8), "window": rng.getrandbits(16),
            "urgent_ptr": rng.getrandbits(16), "reserved": rng.getrandbits(4),
        }  # fmt: skip

        built = Ethernet(
            **BUILD[Ethernet],
            payload=IPv4(
                **ip,
                next_level_protocol=IPProtocol.TCP,
                source=source,
                destination=destination,
                options=[IPv4Option(copied=True, number=20, data=b"\0\0")]
                * with_options,
                payload=TCP(
                    **segment,
                    options=[TCPOption(number=2, data=mss.to_bytes(2))] * with_options,
                    payload=payload,
                ).with_checksum(source, destination),
            ),
        )
        expected = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(
                src=source, dst=destination, ttl=ip["ttl"], id=ip["identification"],
                flags=ip["flags"], frag=ip["fragment_offset"],
                tos=ip["dscp"] << 2 | ip["ecn"], proto=6,
                options=[IPOption(b"\x94\x04\0\0")] * with_options,
            )
            / ScapyTCP(
                sport=segment["source"], dport=segment["destination"],
                seq=segment["sequence"], ack=segment["acknowledgement"],
                flags=(segment["reserved"] & 1) << 8 | segment["flags"],
                reserved=segment["reserved"] >> 1,
                window=segment["window"], urgptr=segment["urgent_ptr"],
                options=[("MSS", mss)] * with_options,
            )
            / payload
        )  # fmt: skip

        assert bytes(built).hex() == bytes(expected).hex()


def test_tcp_checksum_over_ipv6_matches_scapy() -> None:
    expected = (
        ScapyIPv6(src="2001:db8::1", dst="2001:db8::2")
        / ScapyTCP(sport=50000, dport=443, flags=0, window=0)
        / b"odd"
    )
    segment = tcp(payload=b"odd").with_checksum(
        "2001:db8::1", IPv6Address("2001:db8::2")
    )

    assert bytes(segment) == bytes(expected)[40:]


def test_payload_may_be_a_buffer_or_a_packet() -> None:
    inner = tcp(payload=b"x")

    for payload in (
        bytes(inner),
        bytearray(bytes(inner)),
        memoryview(bytes(inner)),
        inner,
    ):
        assert ipv4(payload=payload).payload == bytes(inner)


def test_keeps_its_own_copy_of_the_payload() -> None:
    buffer = bytearray(b"hello")
    segment = tcp(payload=buffer)
    buffer[:] = b"XXXXX"

    assert segment.payload == b"hello"


# The caller wins


def test_passed_lengths_and_checksums_are_kept() -> None:
    packet = ipv4(header_length=7, total_length=9, checksum=0x1234, payload=b"hello")
    segment = tcp(data_offset=3, checksum=0x1234, payload=b"hello")

    assert (packet.header_length, packet.total_length, packet.checksum) == (
        7,
        9,
        0x1234,
    )
    assert (segment.data_offset, segment.checksum) == (3, 0x1234)
    assert bytes(packet)[20:] == bytes(segment)[20:] == b"hello"
    assert bytes(TCPOption(number=2, length=9, data=b"ab")) == b"\x02\x09ab"


def test_none_computes_a_length_or_checksum() -> None:
    assert ipv4(total_length=None, checksum=None) == ipv4()
    wrong = ipv4(total_length=9, checksum=0x1234, payload=b"hello")

    assert wrong.replace(total_length=None, checksum=None) == ipv4(payload=b"hello")


# Errors

RANGES = [
    (Ethernet, "ethertype", 16), (IPv4, "version", 4), (IPv4, "header_length", 4),
    (IPv4, "dscp", 6), (IPv4, "ecn", 2), (IPv4, "total_length", 16),
    (IPv4, "identification", 16), (IPv4, "flags", 3), (IPv4, "fragment_offset", 13),
    (IPv4, "ttl", 8), (IPv4, "next_level_protocol", 8), (IPv4, "checksum", 16),
    (IPv4Option, "class_", 2), (IPv4Option, "number", 5), (IPv4Option, "length", 8),
    (TCP, "source", 16), (TCP, "destination", 16), (TCP, "sequence", 32),
    (TCP, "acknowledgement", 32), (TCP, "data_offset", 4), (TCP, "reserved", 4),
    (TCP, "flags", 8), (TCP, "window", 16), (TCP, "checksum", 16),
    (TCP, "urgent_ptr", 16), (TCPOption, "number", 8), (TCPOption, "length", 8),
    (VLAN, "priority_code_point", 3), (VLAN, "vlan_identifier", 12),
    (VLAN, "ethertype", 16), (ARP, "hardware_type", 16), (ARP, "protocol_type", 16),
    (ARP, "hw_addr_len", 8), (ARP, "proto_addr_len", 8), (ARP, "operation", 16),
    (IPv6, "version", 4), (IPv6, "traffic_class", 8), (IPv6, "flow_label", 20),
    (IPv6, "payload_length", 16), (IPv6, "next_header", 8), (IPv6, "hop_limit", 8),
    (UDP, "source", 16), (UDP, "destination", 16), (UDP, "length", 16),
    (UDP, "checksum", 16), (ICMP, "icmp_type", 8), (ICMP, "icmp_code", 8),
    (ICMP, "checksum", 16), (ICMPEchoRequest, "identifier", 16),
    (ICMPEchoRequest, "sequence_number", 16), (ICMPEchoReply, "identifier", 16),
    (ICMPEchoReply, "sequence_number", 16),
    (ICMPDestinationUnreachable, "unused", 16),
    (ICMPDestinationUnreachable, "next_hop_mtu", 16), (ICMPTimeExceeded, "unused", 32),
    (ICMPv6, "icmpv6_type", 8), (ICMPv6, "icmpv6_code", 8), (ICMPv6, "checksum", 16),
    (ICMPv6EchoRequest, "identifier", 16), (ICMPv6EchoRequest, "sequence_number", 16),
    (ICMPv6EchoReply, "identifier", 16), (ICMPv6EchoReply, "sequence_number", 16),
    (VXLAN, "flags", 8), (VXLAN, "reserved1", 24), (VXLAN, "vni", 24),
    (VXLAN, "reserved2", 8), (FlowControl, "command", 16), (FlowControl, "quanta", 16),
    (SLL, "packet_type", 16), (SLL, "link_layer_address_type", 16),
    (SLL, "link_layer_address_len", 16), (SLL, "protocol", 16),
    (SLL2, "protocol_type", 16), (SLL2, "reserved", 16), (SLL2, "interface_index", 32),
    (SLL2, "arphrd_type", 16), (SLL2, "packet_type", 8),
    (SLL2, "link_layer_address_length", 8), (USBPcap, "header_length", 16),
    (USBPcap, "irp_id", 64), (USBPcap, "status", 32), (USBPcap, "function", 16),
    (USBPcap, "reserved_info", 7), (USBPcap, "bus", 16), (USBPcap, "device", 16),
    (USBPcap, "reserved_endpoint", 3), (USBPcap, "endpoint", 4),
    (USBPcap, "transfer", 8), (USBPcap, "data_length", 32), (DHCP, "op", 8),
    (DHCP, "htype", 8), (DHCP, "hlen", 8), (DHCP, "hops", 8), (DHCP, "xid", 32),
    (DHCP, "secs", 16), (DHCP, "flags", 16), (IPv6Extension, "next_header", 8),
    (IPv6Extension, "hdr_ext_len", 8), (IPv6Routing, "next_header", 8),
    (IPv6Routing, "hdr_ext_len", 8), (IPv6Routing, "routing_type", 8),
    (IPv6Routing, "segments_left", 8), (IPv6Fragment, "next_header", 8),
    (IPv6Fragment, "reserved", 8), (IPv6Fragment, "fragment_offset", 13),
    (IPv6Fragment, "reserved2", 2), (IPv6Fragment, "id", 32),
    (NDPOption, "option_type", 8), (NDPOption, "length", 8),
    (ICMPv6RouterSolicit, "icmpv6_type", 8), (ICMPv6RouterSolicit, "icmpv6_code", 8),
    (ICMPv6RouterSolicit, "checksum", 16), (ICMPv6RouterSolicit, "reserved", 32),
    (ICMPv6RouterAdvert, "hop_limit", 8), (ICMPv6RouterAdvert, "flags", 8),
    (ICMPv6RouterAdvert, "lifetime", 16), (ICMPv6RouterAdvert, "reachable_time", 32),
    (ICMPv6RouterAdvert, "retrans_time", 32), (ICMPv6NeighborSolicit, "reserved", 32),
    (ICMPv6NeighborAdvert, "flags", 8), (ICMPv6NeighborAdvert, "reserved", 24),
    (ICMPv6Redirect, "reserved", 32), (GRE, "recursion_control", 3),
    (GRE, "zero_flags", 5), (GRE, "version", 3), (GRE, "protocol_type", 16),
    (GRE, "checksum", 16), (GRE, "offset", 16), (GRE, "key", 32),
    (GRE, "sequence", 32), (DNS, "id", 16), (DNS, "opcode", 4), (DNS, "rcode", 4),
    (DNS, "query_count", 16), (DNS, "response_count", 16),
    (DNS, "authority_rr_count", 16), (DNS, "additional_rr_count", 16),
    (DNSQuery, "qtype", 16), (DNSQuery, "qclass", 16), (DNSResponse, "rtype", 16),
    (DNSResponse, "rclass", 16), (DNSResponse, "ttl", 32),
    (DNSResponse, "data_len", 16),
]  # fmt: skip


@pytest.mark.parametrize(("cls", "field", "bits"), RANGES)
def test_numbers_must_fit_their_field(cls: Any, field: str, bits: int) -> None:
    largest = (1 << bits) - 1
    assert getattr(cls(**(BUILD[cls] | {field: largest})), field) == largest

    for value in (largest + 1, -1, 1 << 200):
        with pytest.raises(PacketError, match=rf"{cls.__name__}\.{field} "):
            cls(**(BUILD[cls] | {field: value}))
        with pytest.raises(PacketError, match=rf"{cls.__name__}\.{field} "):
            cls(**BUILD[cls]).replace(**{field: value})


@pytest.mark.parametrize(
    ("build", "field"),
    [
        (lambda: ipv4(payload=bytes(65516)), "IPv4.payload"),
        (lambda: tcp(payload=bytes(65516)), "TCP.payload"),
        (lambda: tcp().replace(payload=bytes(65516)), "TCP.payload"),
        (lambda: UDP(source=1, destination=2, payload=bytes(65528)), "UDP.payload"),
        (lambda: ICMP(icmp_type=8, payload=bytes(65532)), "ICMP.payload"),
        (lambda: ICMPEchoReply(payload=bytes(65528)), "ICMPEchoReply.payload"),
        (lambda: ICMPv6(icmpv6_type=1, payload=bytes(65532)), "ICMPv6.payload"),
        (lambda: ICMPv6EchoReply(payload=bytes(65528)), "ICMPv6EchoReply.payload"),
        (lambda: IPv6(**BUILD[IPv6], payload=bytes(65536)), "IPv6.payload"),
        (
            lambda: SLL(link_layer_address=bytes(9), protocol=0),
            "SLL.link_layer_address",
        ),
        (
            lambda: USBPcap(**BUILD[USBPcap], header_payload=bytes(65509)),
            "USBPcap.header_payload",
        ),
        (lambda: DHCP(**BUILD[DHCP], sname=bytes(65)), "DHCP.sname"),
        (
            lambda: IPv6Extension(next_header=6, options=bytes(2047)),
            "IPv6Extension.options",
        ),
        (
            lambda: IPv6Routing(**BUILD[IPv6Routing], data=bytes(2052)),
            "IPv6Routing.data",
        ),
        (lambda: IPv6Routing(**BUILD[IPv6Routing], data=bytes(5)), "IPv6Routing.data"),
        (lambda: NDPOption(option_type=4, data=bytes(2039)), "NDPOption.data"),
        (
            lambda: DNSResponse(name=".", rtype=1, data=bytes(65536)),
            "DNSResponse.data",
        ),
        (
            lambda: DNS(queries=[DNSQuery(qname=".", qtype=1)] * 65536),
            "DNS.queries",
        ),
        (
            lambda: ICMPv6RouterSolicit(
                options=[NDPOption(option_type=4, data=bytes(2038))] * 33
            ),
            "ICMPv6RouterSolicit.options",
        ),
        (lambda: DHCP(**BUILD[DHCP], file=bytes(129)), "DHCP.file"),
        (lambda: DHCP(**BUILD[DHCP], chaddr_pad=bytes(11)), "DHCP.chaddr_pad"),
        (
            lambda: IPv6(source="192.0.2.1", destination="::1", next_header=6),
            "IPv6.source",
        ),
        (lambda: TCPOption(number=2, data=bytes(254)), "TCPOption.data"),
        (lambda: tcp(options=[TCPOption(number=1)] * 41), "TCP.options"),
        (lambda: ipv4(options=[IPv4Option(number=1)] * 41), "IPv4.options"),
        (lambda: TCPOption(number=1, data=b"x"), "TCPOption.data"),
        (lambda: TCPOption(number=0, length=2), "TCPOption.length"),
        (lambda: IPv4Option(number=1, data=b"x"), "IPv4Option.data"),
        (lambda: ipv4(source="192.0.2.256"), "IPv4.source"),
        (lambda: ipv4(source="::1"), "IPv4.source"),
        (
            lambda: Ethernet(destination="z", source="z", ethertype=0),
            "Ethernet.destination",
        ),
    ],
)
def test_values_that_do_not_fit_name_the_field(
    build: Callable[[], Any], field: str
) -> None:
    with pytest.raises(PacketError, match=rf"^{field} "):
        build()


def test_the_largest_packets_fit() -> None:
    assert ipv4(payload=bytes(65515)).total_length == 65535
    assert IPv6(**BUILD[IPv6], payload=bytes(65535)).payload_length == 65535
    assert UDP(source=1, destination=2, payload=bytes(65527)).length == 65535
    assert TCPOption(number=2, data=bytes(253)).length == 255
    assert IPv6Extension(next_header=6, options=bytes(2046)).hdr_ext_len == 255
    assert tcp(options=[TCPOption(number=1)] * 40).data_offset == 15


@pytest.mark.parametrize("cls", CLASSES)
def test_wrong_types_and_names_are_type_errors(cls: Any) -> None:
    packet = cls(**BUILD[cls])
    for field in FIELDS[cls.__name__]:
        wrong: list[object] = [object(), 1.5]
        if not isinstance(getattr(packet, field), TEXT):
            wrong.append("5")
        if field not in COMPUTED and (cls, field) not in OPTIONAL:
            wrong.append(None)
        for value in wrong:
            with pytest.raises(TypeError):
                cls(**(BUILD[cls] | {field: value}))
            with pytest.raises(TypeError):
                packet.replace(**{field: value})
    with pytest.raises(TypeError, match="misspelled"):
        cls(**BUILD[cls], misspelled=1)
    with pytest.raises(TypeError, match="misspelled"):
        packet.replace(misspelled=1)
    with pytest.raises(TypeError):
        cls(1)


ODD: list[Any] = [
    None, 7, -1, 2**70, 1.5, "example.com", "\ud800", b"ab", bytearray(b"a"), {},
    [1], ["a"], [None], (b"x",), [MACAddress(bytes(6))], object(), object,
]  # fmt: skip


@pytest.mark.parametrize("cls", CLASSES)
def test_errors_show_no_names_from_rust(cls: Any) -> None:
    packet = cls(**BUILD[cls])
    for field in FIELDS[cls.__name__]:
        for value in ODD:
            error: BaseException | None = None
            try:
                packet.replace(**{field: value})
            except (TypeError, ValueError) as caught:
                error = caught
            while error:
                rust = r"`|extract|Input|\b(Vec|String|Option|[iu]\d+)\b"
                assert not re.search(rust, str(error)), f"{field}={value!r}"
                error = error.__cause__


@pytest.mark.parametrize(
    ("cls", "field", "item"),
    [
        (IPv4, "options", "IPv4Option"),
        (TCP, "options", "TCPOption"),
        (ICMPv6RouterSolicit, "options", "NDPOption"),
        (DNS, "queries", "DNSQuery"),
        (DNS, "additional", "DNSResponse"),
    ],
)
def test_errors_name_the_items_of_a_sequence(cls: Any, field: str, item: str) -> None:
    for value, problem in [
        ("example.com", "got str"),
        (7, "got int"),
        ([7], "but an item is of type int"),
    ]:
        text = f"^expected a sequence of {item}, {problem}"
        with pytest.raises(TypeError, match=text):
            cls(**(BUILD[cls] | {field: value}))


def test_options_and_addresses_of_another_protocol_are_type_errors() -> None:
    with pytest.raises(TypeError):
        ICMPv6RouterSolicit(options=[TCPOption(number=1)])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        tcp(options=[IPv4Option(number=1)])
    with pytest.raises(TypeError):
        ipv4(source=IPv6Address("::1"))


def test_checksum_addresses_must_be_valid_and_match() -> None:
    with pytest.raises(PacketError, match="source"):
        tcp().with_checksum("nowhere", DESTINATION)
    with pytest.raises(PacketError, match="same IP version"):
        tcp().with_checksum(SOURCE, "::1")
    with pytest.raises(TypeError):
        tcp().with_checksum(1, 2)  # type: ignore[arg-type]


def test_a_segment_too_large_for_ip_gets_no_checksum() -> None:
    segment = TCP.parse(bytes(65536))

    assert segment.replace(source=1).source == 1
    with pytest.raises(PacketError, match=r"TCP\.payload is too large"):
        segment.with_checksum(SOURCE, DESTINATION)


# Editing


def test_replace_recomputes_what_was_never_passed() -> None:
    packet = ipv4(payload=b"hello")
    before = bytes(packet)
    longer = packet.replace(payload=b"hello world!", ttl=3)

    assert longer == ipv4(payload=b"hello world!", ttl=3)
    assert longer.total_length == 32
    assert bytes(longer) == bytes(
        IP(src=SOURCE, dst=DESTINATION, id=0, ttl=3, proto=6) / b"hello world!"
    )
    assert bytes(packet) == before


def test_replace_keeps_what_was_passed() -> None:
    packet = ipv4(total_length=9, checksum=0x1234).replace(payload=b"hello")
    assert (packet.total_length, packet.checksum) == (9, 0x1234)

    packet = ipv4().replace(checksum=0x1234).replace(ttl=1)
    assert packet.checksum == 0x1234


def test_replace_with_a_wrong_length_keeps_the_other_parts() -> None:
    option = IPv4Option(copied=True, number=20, data=b"\0\0")
    packet = ipv4(header_length=5, total_length=5, options=[option], payload=b"abc")

    assert bytes(packet.replace(payload=b"xy"))[20:] == bytes(option) + b"xy"
    assert bytes(packet.replace(options=[]))[20:] == b"abc"


@pytest.mark.parametrize(
    ("change", "start", "new"),
    [
        ({"ttl": 1}, 8, b"\x01"),
        ({"ecn": 2}, 1, b"\xba"),
        ({"flags": 1}, 6, b"\x20"),
        ({"fragment_offset": 0x1FFF}, 6, b"\x5f\xff"),
        ({"source": "1.2.3.4"}, 12, b"\1\2\3\4"),
        ({"total_length": 1}, 2, b"\0\1"),
    ],
)
def test_replace_on_a_parsed_packet_changes_only_the_named_field(
    change: dict[str, Any], start: int, new: bytes
) -> None:
    expected = PACKET[:start] + new + PACKET[start + len(new) :]

    assert bytes(IPv4.parse(PACKET).replace(**change)) == expected


def test_replace_swaps_the_parts_of_a_parsed_packet() -> None:
    packet = IPv4.parse(PACKET)

    assert bytes(packet.replace(payload=b"new")) == IPV4_HEADER + b"new"
    without_options = packet.replace(options=[], header_length=packet.header_length)
    assert bytes(without_options) == IPV4_HEADER[:20] + SEGMENT
    assert bytes(TCP.parse(SEGMENT).replace(payload=b"")) == TCP_HEADER


def test_replace_can_change_the_kind_of_a_parsed_option() -> None:
    nop = TCPOption.parse(b"\x01")
    assert bytes(nop.replace(number=2, data=b"ab")) == b"\x02\x04ab"
    mss = TCPOption.parse(b"\x02\x04ab")
    assert bytes(mss.replace(number=1, length=None, data=b"")) == b"\x01"
    assert bytes(mss.replace(data=b"abc", length=4)) == b"\x02\x04abc"
    assert bytes(mss.replace(data=b"abc", length=None)) == b"\x02\x05abc"


def test_replace_after_with_checksum_uses_the_same_addresses() -> None:
    def expected(payload: bytes) -> int:
        ip = IP(src=SOURCE, dst=DESTINATION)
        segment = ScapyTCP(sport=50000, dport=443, flags=0, window=0)
        return int(IP(bytes(ip / segment / payload))[ScapyTCP].chksum)

    assert tcp(payload=b"one").checksum == 0
    assert tcp().replace(payload=b"one").checksum == 0
    segment = tcp(payload=b"one").with_checksum(SOURCE, DESTINATION)
    assert segment.checksum == expected(b"one")
    assert segment.replace(payload=b"three").checksum == expected(b"three")
    assert segment.replace(checksum=7).replace(payload=b"three").checksum == 7
    parsed = TCP.parse(bytes(tcp(payload=b"one", checksum=5)))
    assert parsed.with_checksum(SOURCE, DESTINATION).checksum == expected(b"one")


@pytest.mark.parametrize("cls", CLASSES)
@given(data=hostile)
def test_replace_without_changes_keeps_hostile_bytes(cls: Any, data: bytes) -> None:
    try:
        packet = cls.parse(data)
    except PacketError:
        return

    assert packet.replace() == packet


# Value behaviour


@pytest.mark.parametrize("cls", CLASSES)
def test_packets_are_immutable(cls: Any) -> None:
    packet = cls(**BUILD[cls])
    before = bytes(packet)

    for field in FIELDS[cls.__name__]:
        with pytest.raises(AttributeError):
            setattr(packet, field, getattr(packet, field))
    assert bytes(packet) == before


@pytest.mark.parametrize("cls", CLASSES)
def test_equal_bytes_make_equal_packets(cls: Any) -> None:
    built = cls(**BUILD[cls])
    parsed = cls.parse(bytes(built))

    assert built == parsed
    assert hash(built) == hash(parsed)
    assert len({built, parsed}) == 1
    assert built != bytes(built)


@pytest.mark.parametrize("cls", CLASSES)
def test_packets_keep_their_own_copy(cls: Any) -> None:
    data = bytes(cls(**BUILD[cls])) + b"rest"
    buffer = bytearray(data)
    packet = cls.parse(buffer)
    before = values(packet)
    buffer[:] = b"\xff" * len(buffer)

    assert packet == cls.parse(data)
    assert values(packet) == before


def test_packets_of_different_classes_differ() -> None:
    data = bytes(20)
    first: object = IPv4.parse(data)

    assert first != TCP.parse(data)


# Round trips


@pytest.mark.parametrize("cls", VALID)
@given(data=st.data())
def test_built_packets_parse_back_to_the_same_values(
    cls: Any, data: st.DataObject
) -> None:
    fields = data.draw(st.fixed_dictionaries(VALID[cls]))
    parsed = cls.parse(bytes(cls(**fields)))

    options = fields.get("options")
    if isinstance(options, list):
        del fields["options"]
        size = sum(map(len, options))
        padding = [type(options[0]).parse(b"\0") for _ in range(-size % 4)]
        assert parsed.options == (*options, *padding)
    assert {name: getattr(parsed, name) for name in fields} == fields
    assert cls(**BUILD[cls]).replace(**fields) == cls(**fields)
