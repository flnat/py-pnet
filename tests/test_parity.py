import copy
from types import SimpleNamespace
from typing import Any

import pnet.datalink
import pnet.packet
import pnet.transport
from parity.check import INVENTORY, STATUS, coverage, gaps
from tests.packets.samples import VALID

TESTED = {cls.__name__ for cls in VALID}


def test_everything_in_pnet_is_accounted_for() -> None:
    assert list(gaps(INVENTORY, STATUS, pnet, TESTED)) == []
    assert coverage(INVENTORY, STATUS) == (
        "36 of 36 packet types of pnet 0.35.0 bound, 0 pending\n"
        "Channels: datalink bound, transport bound"
    )


def test_names_an_entry_without_a_status() -> None:
    for kind, entry in [
        ("packets", "udp::Udp"),
        ("constants", "tcp::TcpFlags"),
        ("checksums", "udp::ipv4_checksum"),
        ("excluded", "gre::U16BE"),
    ]:
        status = copy.deepcopy(STATUS)
        del status[kind][entry]
        (gap,) = gaps(INVENTORY, status, pnet, TESTED)
        assert gap.startswith(f"{entry}: must be exactly one")

    status = copy.deepcopy(STATUS)
    del status["channels"]["datalink::Config"]
    assert "datalink::Config: must be exactly one" in "\n".join(
        gaps(INVENTORY, status, pnet, TESTED)
    )


def test_names_a_missing_class_field_constant_or_checksum() -> None:
    api = SimpleNamespace(**vars(pnet.packet))
    del api.ARP
    api.UDP = SimpleNamespace(source=1, destination=2, length=3, checksum=4)
    api.IPv4Flags = SimpleNamespace(__members__={"DONT_FRAGMENT": 2, "OTHER": 4})

    package = SimpleNamespace(**(vars(pnet) | {"packet": api}))
    assert sorted(gaps(INVENTORY, STATUS, package, TESTED)) == [
        "arp::Arp: pnet.packet has no ARP",
        "ipv4::Ipv4Flags: IPv4Flags MOREFRAGMENTS = 1 is missing",
        "ipv4::Ipv4Flags: IPv4Flags OTHER = 4 is not in pnet",
        "udp::Udp.payload: UDP has no payload",
        "udp::ipv4_checksum: pnet.packet has no UDP.with_checksum",
        "udp::ipv6_checksum: pnet.packet has no UDP.with_checksum",
    ]


def test_names_a_class_without_a_round_trip_test() -> None:
    assert list(gaps(INVENTORY, STATUS, pnet, TESTED - {"VLAN"})) == [
        "vlan::Vlan: VLAN has no round-trip test"
    ]


def test_names_a_status_for_something_pnet_does_not_have() -> None:
    status = copy.deepcopy(STATUS)
    status["excluded"]["tcp::Gone"] = "reason"
    status["pending"]["epic-gone"] = ["gone::*"]

    assert sorted(gaps(INVENTORY, status, pnet, TESTED)) == [
        "gone::*: listed in status.toml, but not in pnet",
        "tcp::Gone: listed in status.toml, but not in pnet",
    ]


def test_checks_an_alias_like_the_type_that_it_stands_for() -> None:
    status = copy.deepcopy(STATUS)
    fields = {"next_header": 1, "hdr_ext_len": 2, "options": 3}

    def found(tested: set[str], **classes: Any) -> list[str]:
        packet = SimpleNamespace(**vars(pnet.packet))
        del packet.IPv6HopByHop
        vars(packet).update(classes)
        package = SimpleNamespace(**(vars(pnet) | {"packet": packet}))
        return sorted(gaps(INVENTORY, status, package, tested))

    assert found(TESTED) == ["ipv6::HopByHop: pnet.packet has no IPv6HopByHop"]

    complete = SimpleNamespace(**fields)
    assert found(TESTED | {"IPv6HopByHop"}, IPv6HopByHop=complete) == []
    del fields["options"]
    assert found(TESTED, IPv6HopByHop=SimpleNamespace(**fields)) == [
        "ipv6::HopByHop.options: IPv6HopByHop has no options",
        "ipv6::HopByHop: IPv6HopByHop has no round-trip test",
    ]


def test_checks_the_members_of_a_channel_type() -> None:
    status = copy.deepcopy(STATUS)
    status["excluded"]["transport::Ecn.CE"] = "reason"

    def found(**names: Any) -> list[str]:
        transport = SimpleNamespace(**(vars(pnet.transport) | names))
        api = SimpleNamespace(**(vars(pnet) | {"transport": transport}))
        return sorted(gaps(INVENTORY, status, api, TESTED))

    assert found() == []
    assert found(ECN=SimpleNamespace(NOT_ECT=0, ECT1=1)) == [
        "transport::Ecn.Ect0: transport.ECN has no ECT0"
    ]
    api = SimpleNamespace(**(vars(pnet) | {"transport": SimpleNamespace()}))
    assert "transport::Ecn: pnet has no transport.ECN" in gaps(
        INVENTORY, status, api, TESTED
    )


def test_checks_the_arguments_of_a_function() -> None:
    status = copy.deepcopy(STATUS)
    status["renamed"]["datalink::Config.linux_fanout"] = "gone"
    assert list(gaps(INVENTORY, status, pnet, TESTED)) == [
        "datalink::Config.linux_fanout: datalink.open_channel has no gone"
    ]


def test_names_an_alias_or_channel_type_that_pnet_does_not_have() -> None:
    status = copy.deepcopy(STATUS)
    status["aliases"]["ipv6::Gone"] = "Gone"
    status["channels"]["datalink::Gone"] = "datalink.Gone"

    assert sorted(gaps(INVENTORY, status, pnet, TESTED)) == [
        "datalink::Gone: listed in status.toml, but not in pnet",
        "ipv6::Gone: listed in status.toml, but not in pnet",
    ]
