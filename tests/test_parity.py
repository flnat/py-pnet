import copy
from types import SimpleNamespace

from parity.check import INVENTORY, STATUS, coverage, gaps
from pnet import packet
from tests.packets.samples import VALID

TESTED = {cls.__name__ for cls in VALID}


def test_everything_in_pnet_is_accounted_for() -> None:
    assert list(gaps(INVENTORY, STATUS, packet, TESTED)) == []
    assert coverage(INVENTORY, STATUS) == (
        "15 of 36 packet types of pnet 0.35.0 bound, 21 pending"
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
        (gap,) = gaps(INVENTORY, status, packet, TESTED)
        assert gap.startswith(f"{entry}: must be exactly one")

    status = copy.deepcopy(STATUS)
    status["pending"]["epic-datalink"] = []
    assert "datalink::Config: must be exactly one" in "\n".join(
        gaps(INVENTORY, status, packet, TESTED)
    )


def test_names_a_missing_class_field_constant_or_checksum() -> None:
    api = SimpleNamespace(**vars(packet))
    del api.ARP
    api.UDP = SimpleNamespace(source=1, destination=2, length=3, checksum=4)
    api.IPv4Flags = SimpleNamespace(__members__={"DONT_FRAGMENT": 2, "OTHER": 4})

    assert sorted(gaps(INVENTORY, STATUS, api, TESTED)) == [
        "arp::Arp: pnet.packet has no ARP",
        "ipv4::Ipv4Flags: IPv4Flags MOREFRAGMENTS = 1 is missing",
        "ipv4::Ipv4Flags: IPv4Flags OTHER = 4 is not in pnet",
        "udp::Udp.payload: UDP has no payload",
        "udp::ipv4_checksum: pnet.packet has no UDP.with_checksum",
        "udp::ipv6_checksum: pnet.packet has no UDP.with_checksum",
    ]


def test_names_a_class_without_a_round_trip_test() -> None:
    assert list(gaps(INVENTORY, STATUS, packet, TESTED - {"VLAN"})) == [
        "vlan::Vlan: VLAN has no round-trip test"
    ]


def test_names_a_status_for_something_pnet_does_not_have() -> None:
    status = copy.deepcopy(STATUS)
    status["excluded"]["tcp::Gone"] = "reason"
    status["pending"]["epic-transport"].append("gone::*")

    assert sorted(gaps(INVENTORY, status, packet, TESTED)) == [
        "gone::*: listed in status.toml, but not in pnet",
        "tcp::Gone: listed in status.toml, but not in pnet",
    ]
