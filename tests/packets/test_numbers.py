"""The number types, such as `EtherType`, and numbers without a name."""

import copy
import pickle
from enum import IntEnum
from typing import Any, assert_type, get_type_hints

import pytest

from pnet._constants import Number
from pnet.datalink import FanoutType
from pnet.packet import (
    ARP,
    DHCP,
    DNS,
    ICMP,
    VLAN,
    ARPHardwareType,
    ARPOperation,
    ClassOfService,
    DHCPHardwareType,
    DHCPOperation,
    DNSClass,
    DNSOpcode,
    DNSQuery,
    DNSRetcode,
    DNSType,
    Ethernet,
    EtherType,
    FlowControl,
    FlowControlOpcode,
    ICMPDestinationUnreachableCode,
    ICMPEchoCode,
    ICMPTimeExceededCode,
    ICMPType,
    ICMPv6,
    ICMPv6EchoCode,
    ICMPv6Type,
    IPProtocol,
    IPv4,
    IPv4Option,
    IPv4OptionNumber,
    NDPCode,
    NDPOption,
    NDPOptionType,
    TCPOption,
    TCPOptionNumber,
)
from pnet.pcap import LinkType
from pnet.transport import ECN
from tests.packets.test_build import RANGES

# The field that each type is for.
FIELD: dict[type[Number], tuple[Any, str]] = {
    EtherType: (Ethernet, "ethertype"),
    IPProtocol: (IPv4, "next_level_protocol"),
    IPv4OptionNumber: (IPv4Option, "number"),
    ECN: (IPv4, "ecn"),
    TCPOptionNumber: (TCPOption, "number"),
    ClassOfService: (VLAN, "priority_code_point"),
    ARPHardwareType: (ARP, "hardware_type"),
    ARPOperation: (ARP, "operation"),
    FlowControlOpcode: (FlowControl, "command"),
    DHCPOperation: (DHCP, "op"),
    DHCPHardwareType: (DHCP, "htype"),
    ICMPType: (ICMP, "icmp_type"),
    ICMPEchoCode: (ICMP, "icmp_code"),
    ICMPDestinationUnreachableCode: (ICMP, "icmp_code"),
    ICMPTimeExceededCode: (ICMP, "icmp_code"),
    ICMPv6Type: (ICMPv6, "icmpv6_type"),
    ICMPv6EchoCode: (ICMPv6, "icmpv6_code"),
    NDPCode: (ICMPv6, "icmpv6_code"),
    NDPOptionType: (NDPOption, "option_type"),
    DNSType: (DNSQuery, "qtype"),
    DNSClass: (DNSQuery, "qclass"),
    DNSOpcode: (DNS, "opcode"),
    DNSRetcode: (DNS, "rcode"),
}
BITS = {(cls, name): bits for cls, name, bits in RANGES}
# `Fanout` has a byte for its type, and a capture file 2 bytes for the link type.
SIZES = {numbers: 1 << BITS[field] for numbers, field in FIELD.items()} | {
    FanoutType: 1 << 8,
    LinkType: 1 << 16,
}
every_type = pytest.mark.parametrize("numbers", SIZES, ids=lambda cls: cls.__name__)


def test_the_table_has_every_type() -> None:
    assert set(SIZES) == set(Number.__subclasses__())


@every_type
def test_every_number_of_the_field_is_a_member(numbers: type[Number]) -> None:
    named = {member.value: member for member in numbers}
    members, size = dict(numbers.__members__), len(numbers)

    for value in range(SIZES[numbers]):
        member = numbers(value)
        assert type(member) is numbers and member == member.value == value
        if value in named:
            assert member is named[value]
        else:
            assert member.name == f"UNKNOWN_{value}"
        # In Python 3.12, `in` looks the number up, as the call above does.
        assert (value in numbers) is (member in numbers) is (value in named)

    # Looking numbers up changes nothing.
    assert list(numbers) == list(named.values()) and len(numbers) == size
    assert dict(numbers.__members__) == members


@every_type
def test_other_values_are_an_error(numbers: type[Number]) -> None:
    others: list[Any] = [SIZES[numbers], -1, 1 << 200, 1.5, "1", None, [1], ([1],)]
    for value in others:
        assert value not in numbers
        with pytest.raises(ValueError, match=f"is not a valid {numbers.__name__}"):
            numbers(value)


@every_type
def test_programs_can_read_the_annotations(numbers: type[Number]) -> None:
    get_type_hints(numbers)  # Raises no error.
    get_type_hints(numbers._missing_)


def test_a_number_without_a_name_works_like_any_other() -> None:
    number = assert_type(ICMPv6Type(143), ICMPv6Type)
    again = ICMPv6Type(143)
    assert repr(number) == "<ICMPv6Type.UNKNOWN_143: 143>"
    assert (str(number), f"{number:#x}", number + 1) == ("143", "0x8f", 144)
    assert number == again == 143 and number != ICMPv6Type(144)
    assert hash(number) == hash(again) == hash(143)
    assert ICMPv6(icmpv6_type=number).icmpv6_type == number
    assert ICMPv6Type(True) is ICMPv6Type.DESTINATION_UNREACHABLE
    assert repr(ICMPType(True)) == "<ICMPType.UNKNOWN_1: 1>"


@pytest.mark.parametrize("value", [128, 143])
def test_numbers_can_be_copied(value: int) -> None:
    number: IntEnum = ICMPv6Type(value)
    copies = [copy.copy(number), copy.deepcopy(number)] + [
        pickle.loads(pickle.dumps(number, protocol))
        for protocol in range(pickle.HIGHEST_PROTOCOL + 1)
    ]
    for other in copies:
        assert type(other) is ICMPv6Type and other.name == number.name
        assert other == number and hash(other) == hash(number)
