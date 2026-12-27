"""Arguments and fields of every packet class, shared by the tests."""

from typing import Any

from hypothesis import strategies as st

from pnet.packet import (
    ARP,
    ICMP,
    TCP,
    UDP,
    VLAN,
    Ethernet,
    ICMPDestinationUnreachable,
    ICMPEchoReply,
    ICMPEchoRequest,
    ICMPTimeExceeded,
    ICMPv6,
    IPv4,
    IPv4Option,
    IPv6,
    MACAddress,
    TCPOption,
)

SOURCE, DESTINATION = "192.0.2.1", "198.51.100.7"
SOURCE6, DESTINATION6 = "2001:db8::1", "2001:db8::2"

# The required arguments of every class, with addresses as text.
BUILD: dict[Any, dict[str, Any]] = {
    Ethernet: {
        "destination": "02:00:00:00:00:02",
        "source": "02:00:00:00:00:01",
        "ethertype": 0x800,
    },
    IPv4: {"source": SOURCE, "destination": DESTINATION, "next_level_protocol": 6},
    IPv4Option: {"number": 20},
    TCP: {"source": 50000, "destination": 443},
    TCPOption: {"number": 2},
    VLAN: {"ethertype": 0x800},
    ARP: {
        "operation": 1,
        "sender_hw_addr": "02:00:00:00:00:01",
        "sender_proto_addr": SOURCE,
        "target_hw_addr": "00:00:00:00:00:00",
        "target_proto_addr": DESTINATION,
    },
    IPv6: {"source": SOURCE6, "destination": DESTINATION6, "next_header": 17},
    UDP: {"source": 50000, "destination": 53},
    ICMP: {"icmp_type": 13},
    ICMPEchoRequest: {},
    ICMPEchoReply: {},
    ICMPDestinationUnreachable: {},
    ICMPTimeExceeded: {},
    ICMPv6: {"icmpv6_type": 128},
}
CLASSES = list(BUILD)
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
    "VLAN": [
        "priority_code_point", "drop_eligible_indicator", "vlan_identifier",
        "ethertype", "payload",
    ],
    "ARP": [
        "hardware_type", "protocol_type", "hw_addr_len", "proto_addr_len", "operation",
        "sender_hw_addr", "sender_proto_addr", "target_hw_addr", "target_proto_addr",
    ],
    "IPv6": [
        "version", "traffic_class", "flow_label", "payload_length", "next_header",
        "hop_limit", "source", "destination", "payload",
    ],
    "UDP": ["source", "destination", "length", "checksum", "payload"],
    "ICMP": ["icmp_type", "icmp_code", "checksum", "payload"],
    "ICMPEchoRequest": [
        "icmp_type", "icmp_code", "checksum", "identifier", "sequence_number",
        "payload",
    ],
    "ICMPEchoReply": [
        "icmp_type", "icmp_code", "checksum", "identifier", "sequence_number",
        "payload",
    ],
    "ICMPDestinationUnreachable": [
        "icmp_type", "icmp_code", "checksum", "unused", "next_hop_mtu", "payload",
    ],
    "ICMPTimeExceeded": ["icmp_type", "icmp_code", "checksum", "unused", "payload"],
    "ICMPv6": ["icmpv6_type", "icmpv6_code", "checksum", "payload"],
}  # fmt: skip


def bits(size: int) -> st.SearchStrategy[int]:
    return st.integers(0, (1 << size) - 1)


tcp_options = st.builds(
    TCPOption, number=st.integers(2, 255), data=st.binary(max_size=8)
)
ipv4_options = st.builds(
    IPv4Option,
    copied=st.booleans(),
    class_=bits(2),
    number=st.integers(2, 31),
    data=st.binary(max_size=8),
)
macs = st.builds(MACAddress, st.binary(min_size=6, max_size=6))
ICMP_FIELDS: dict[str, st.SearchStrategy[Any]] = {
    "icmp_type": bits(8),
    "icmp_code": bits(8),
    "checksum": bits(16),
    "payload": st.binary(),
}
# Valid values for every class. The round-trip test runs once for each entry.
VALID: dict[Any, dict[str, st.SearchStrategy[Any]]] = {
    Ethernet: {
        "destination": macs, "source": macs, "ethertype": bits(16),
        "payload": st.binary(),
    },
    IPv4: {
        "version": bits(4), "dscp": bits(6), "ecn": bits(2), "identification": bits(16),
        "flags": bits(3), "fragment_offset": bits(13), "ttl": bits(8),
        "next_level_protocol": bits(8), "checksum": bits(16),
        "source": st.ip_addresses(v=4), "destination": st.ip_addresses(v=4),
        "options": st.lists(ipv4_options, max_size=4), "payload": st.binary(),
    },
    IPv4Option: {
        "copied": st.booleans(), "class_": bits(2), "number": st.integers(2, 31),
        "data": st.binary(max_size=253),
    },
    TCP: {
        "source": bits(16), "destination": bits(16), "sequence": bits(32),
        "acknowledgement": bits(32), "reserved": bits(4), "flags": bits(8),
        "window": bits(16), "checksum": bits(16), "urgent_ptr": bits(16),
        "options": st.lists(tcp_options, max_size=4), "payload": st.binary(),
    },
    TCPOption: {"number": st.integers(2, 255), "data": st.binary(max_size=253)},
    VLAN: {
        "priority_code_point": bits(3), "drop_eligible_indicator": st.booleans(),
        "vlan_identifier": bits(12), "ethertype": bits(16), "payload": st.binary(),
    },
    ARP: {
        "hardware_type": bits(16), "protocol_type": bits(16), "hw_addr_len": bits(8),
        "proto_addr_len": bits(8), "operation": bits(16), "sender_hw_addr": macs,
        "sender_proto_addr": st.ip_addresses(v=4), "target_hw_addr": macs,
        "target_proto_addr": st.ip_addresses(v=4),
    },
    IPv6: {
        "version": bits(4), "traffic_class": bits(8), "flow_label": bits(20),
        "next_header": bits(8), "hop_limit": bits(8), "source": st.ip_addresses(v=6),
        "destination": st.ip_addresses(v=6), "payload": st.binary(),
    },
    UDP: {
        "source": bits(16), "destination": bits(16), "length": bits(16),
        "checksum": bits(16), "payload": st.binary(),
    },
    ICMP: ICMP_FIELDS,
    ICMPEchoRequest: ICMP_FIELDS | {
        "identifier": bits(16), "sequence_number": bits(16),
    },
    ICMPEchoReply: ICMP_FIELDS | {
        "identifier": bits(16), "sequence_number": bits(16),
    },
    ICMPDestinationUnreachable: ICMP_FIELDS | {
        "unused": bits(16), "next_hop_mtu": bits(16),
    },
    ICMPTimeExceeded: ICMP_FIELDS | {"unused": bits(32)},
    ICMPv6: {
        "icmpv6_type": bits(8), "icmpv6_code": bits(8), "checksum": bits(16),
        "payload": st.binary(),
    },
}  # fmt: skip
