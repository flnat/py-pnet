"""Arguments and fields of every packet class, shared by the tests."""

from typing import Any

from hypothesis import strategies as st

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
    IPv4,
    IPv4Option,
    IPv6,
    IPv6Extension,
    IPv6Fragment,
    IPv6Routing,
    MACAddress,
    NDPOption,
    TCPOption,
    USBPcap,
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
    ICMPv6EchoRequest: {},
    ICMPv6EchoReply: {},
    VXLAN: {"vni": 5},
    FlowControl: {"quanta": 0xFFFF},
    SLL: {"link_layer_address": b"\2\0\0\0\0\1", "protocol": 0x800},
    SLL2: {"link_layer_address": b"\2\0\0\0\0\1", "protocol_type": 0x800},
    USBPcap: {"function": 9, "bus": 1, "device": 2, "endpoint": 1, "transfer": 3},
    DHCP: {"op": 1, "chaddr": "02:00:00:00:00:01"},
    IPv6Extension: {"next_header": 17},
    IPv6Routing: {"next_header": 17, "routing_type": 4},
    IPv6Fragment: {"next_header": 17},
    NDPOption: {"option_type": 1},
    ICMPv6RouterSolicit: {},
    ICMPv6RouterAdvert: {},
    ICMPv6NeighborSolicit: {"target_addr": DESTINATION6},
    ICMPv6NeighborAdvert: {"target_addr": DESTINATION6},
    ICMPv6Redirect: {"target_addr": SOURCE6, "dest_addr": DESTINATION6},
    GRE: {"protocol_type": 0x800},
    DNS: {},
    DNSQuery: {"qname": "example.com", "qtype": 1},
    DNSResponse: {"name": "example.com", "rtype": 1},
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
    "ICMPv6EchoRequest": [
        "icmpv6_type", "icmpv6_code", "checksum", "identifier", "sequence_number",
        "payload",
    ],
    "ICMPv6EchoReply": [
        "icmpv6_type", "icmpv6_code", "checksum", "identifier", "sequence_number",
        "payload",
    ],
    "VXLAN": ["flags", "reserved1", "vni", "reserved2", "payload"],
    "FlowControl": ["command", "quanta", "payload"],
    "SLL": [
        "packet_type", "link_layer_address_type", "link_layer_address_len",
        "link_layer_address", "protocol", "payload",
    ],
    "SLL2": [
        "protocol_type", "reserved", "interface_index", "arphrd_type", "packet_type",
        "link_layer_address_length", "link_layer_address", "payload",
    ],
    "USBPcap": [
        "header_length", "irp_id", "status", "function", "reserved_info", "pdo_to_fdo",
        "bus", "device", "direction", "reserved_endpoint", "endpoint", "transfer",
        "data_length", "header_payload", "payload",
    ],
    "DHCP": [
        "op", "htype", "hlen", "hops", "xid", "secs", "flags", "ciaddr", "yiaddr",
        "siaddr", "giaddr", "chaddr", "chaddr_pad", "sname", "file", "options",
    ],
    "IPv6Extension": ["next_header", "hdr_ext_len", "options", "payload"],
    "IPv6Routing": [
        "next_header", "hdr_ext_len", "routing_type", "segments_left", "data",
        "payload",
    ],
    "IPv6Fragment": [
        "next_header", "reserved", "fragment_offset", "reserved2", "more_fragments",
        "id", "payload",
    ],
    "NDPOption": ["option_type", "length", "data"],
    "ICMPv6RouterSolicit": [
        "icmpv6_type", "icmpv6_code", "checksum", "reserved", "options",
    ],
    "ICMPv6RouterAdvert": [
        "icmpv6_type", "icmpv6_code", "checksum", "hop_limit", "flags", "lifetime",
        "reachable_time", "retrans_time", "options",
    ],
    "ICMPv6NeighborSolicit": [
        "icmpv6_type", "icmpv6_code", "checksum", "reserved", "target_addr", "options",
    ],
    "ICMPv6NeighborAdvert": [
        "icmpv6_type", "icmpv6_code", "checksum", "flags", "reserved", "target_addr",
        "options",
    ],
    "ICMPv6Redirect": [
        "icmpv6_type", "icmpv6_code", "checksum", "reserved", "target_addr",
        "dest_addr", "options",
    ],
    "GRE": [
        "checksum_present", "routing_present", "key_present", "sequence_present",
        "strict_source_route", "recursion_control", "zero_flags", "version",
        "protocol_type", "checksum", "offset", "key", "sequence", "payload",
    ],
    "DNS": [
        "id", "is_response", "opcode", "is_authoritative", "is_truncated",
        "is_recursion_desirable", "is_recursion_available", "zero_reserved",
        "is_answer_authenticated", "is_non_authenticated_data", "rcode",
        "query_count", "response_count", "authority_rr_count", "additional_rr_count",
        "queries", "responses", "authorities", "additional", "payload",
    ],
    "DNSQuery": ["qname", "qtype", "qclass"],
    "DNSResponse": ["name", "rtype", "rclass", "ttl", "data_len", "data"],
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


def words(first: int) -> st.SearchStrategy[bytes]:
    """Bytes that end where a unit of 8 bytes ends, after `first` bytes in it."""
    sizes = st.integers(1, 4).map(lambda units: units * 8 - first)
    return sizes.flatmap(lambda size: st.binary(min_size=size, max_size=size))


ICMP_FIELDS: dict[str, st.SearchStrategy[Any]] = {
    "icmp_type": bits(8),
    "icmp_code": bits(8),
    "checksum": bits(16),
    "payload": st.binary(),
}
ICMPV6_FIELDS: dict[str, st.SearchStrategy[Any]] = {
    "icmpv6_type": bits(8),
    "icmpv6_code": bits(8),
    "checksum": bits(16),
    "payload": st.binary(),
}
NDP_FIELDS: dict[str, st.SearchStrategy[Any]] = {
    "icmpv6_type": bits(8),
    "icmpv6_code": bits(8),
    "checksum": bits(16),
    "options": st.lists(
        st.builds(NDPOption, option_type=bits(8), data=words(2)), max_size=4
    ),
}
names = st.lists(
    st.text("abcXYZ019-_ ü", min_size=1, max_size=20), min_size=1, max_size=6
).map(".".join)
# Types whose data has no names, which would have to be valid.
types = st.sampled_from([1, 16, 28, 41, 257, 65535])
RECORD_FIELDS: dict[str, st.SearchStrategy[Any]] = {
    "name": names, "rtype": types, "rclass": bits(16), "ttl": bits(32),
    "data": st.binary(max_size=40),
}  # fmt: skip
QUERY_FIELDS: dict[str, st.SearchStrategy[Any]] = {
    "qname": names, "qtype": bits(16), "qclass": bits(16),
}  # fmt: skip
records = st.lists(st.builds(DNSResponse, **RECORD_FIELDS), max_size=3).map(tuple)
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
    ICMPv6: ICMPV6_FIELDS,
    ICMPv6EchoRequest: ICMPV6_FIELDS | {
        "identifier": bits(16), "sequence_number": bits(16),
    },
    ICMPv6EchoReply: ICMPV6_FIELDS | {
        "identifier": bits(16), "sequence_number": bits(16),
    },
    VXLAN: {
        "flags": bits(8), "reserved1": bits(24), "vni": bits(24), "reserved2": bits(8),
        "payload": st.binary(),
    },
    FlowControl: {"command": bits(16), "quanta": bits(16), "payload": st.binary()},
    SLL: {
        "packet_type": bits(16), "link_layer_address_type": bits(16),
        "link_layer_address": st.binary(max_size=8), "protocol": bits(16),
        "payload": st.binary(),
    },
    SLL2: {
        "protocol_type": bits(16), "reserved": bits(16), "interface_index": bits(32),
        "arphrd_type": bits(16), "packet_type": bits(8),
        "link_layer_address": st.binary(max_size=8), "payload": st.binary(),
    },
    USBPcap: {
        "irp_id": bits(64), "status": bits(32), "function": bits(16),
        "reserved_info": bits(7), "pdo_to_fdo": st.booleans(), "bus": bits(16),
        "device": bits(16), "direction": st.booleans(), "reserved_endpoint": bits(3),
        "endpoint": bits(4), "transfer": bits(8), "header_payload": st.binary(),
        "payload": st.binary(),
    },
    DHCP: {
        "op": bits(8), "htype": bits(8), "hlen": bits(8), "hops": bits(8),
        "xid": bits(32), "secs": bits(16), "flags": bits(16),
        "ciaddr": st.ip_addresses(v=4), "yiaddr": st.ip_addresses(v=4),
        "siaddr": st.ip_addresses(v=4), "giaddr": st.ip_addresses(v=4), "chaddr": macs,
        "chaddr_pad": st.binary(min_size=10, max_size=10),
        "sname": st.binary(min_size=64, max_size=64),
        "file": st.binary(min_size=128, max_size=128), "options": st.binary(),
    },
    IPv6Extension: {
        "next_header": bits(8), "options": words(2), "payload": st.binary(),
    },
    IPv6Routing: {
        "next_header": bits(8), "routing_type": bits(8), "segments_left": bits(8),
        "data": words(4), "payload": st.binary(),
    },
    IPv6Fragment: {
        "next_header": bits(8), "reserved": bits(8), "fragment_offset": bits(13),
        "reserved2": bits(2), "more_fragments": st.booleans(), "id": bits(32),
        "payload": st.binary(),
    },
    NDPOption: {"option_type": bits(8), "data": words(2)},
    ICMPv6RouterSolicit: NDP_FIELDS | {"reserved": bits(32)},
    ICMPv6RouterAdvert: NDP_FIELDS | {
        "hop_limit": bits(8), "flags": bits(8), "lifetime": bits(16),
        "reachable_time": bits(32), "retrans_time": bits(32),
    },
    ICMPv6NeighborSolicit: NDP_FIELDS | {
        "reserved": bits(32), "target_addr": st.ip_addresses(v=6),
    },
    ICMPv6NeighborAdvert: NDP_FIELDS | {
        "flags": bits(8), "reserved": bits(24), "target_addr": st.ip_addresses(v=6),
    },
    ICMPv6Redirect: NDP_FIELDS | {
        "reserved": bits(32), "target_addr": st.ip_addresses(v=6),
        "dest_addr": st.ip_addresses(v=6),
    },
    GRE: {
        "checksum_present": st.booleans(), "routing_present": st.just(False),
        "strict_source_route": st.booleans(), "recursion_control": bits(3),
        "zero_flags": bits(5), "version": bits(3), "protocol_type": bits(16),
        "key": st.none() | bits(32), "sequence": st.none() | bits(32),
        "payload": st.binary(),
    },
    DNS: {
        "id": bits(16), "is_response": st.booleans(), "opcode": bits(4),
        "is_authoritative": st.booleans(), "is_truncated": st.booleans(),
        "is_recursion_desirable": st.booleans(),
        "is_recursion_available": st.booleans(), "zero_reserved": st.booleans(),
        "is_answer_authenticated": st.booleans(),
        "is_non_authenticated_data": st.booleans(), "rcode": bits(4),
        "queries": st.lists(st.builds(DNSQuery, **QUERY_FIELDS), max_size=3).map(tuple),
        "responses": records, "authorities": records, "additional": records,
        "payload": st.binary(),
    },
    DNSQuery: QUERY_FIELDS,
    DNSResponse: RECORD_FIELDS,
}  # fmt: skip
