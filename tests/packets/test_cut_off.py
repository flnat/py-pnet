"""Packets that end inside their header, before the options are complete."""

from typing import Any

import pytest

from pnet.packet import (
    DNS,
    GRE,
    TCP,
    DNSQuery,
    DNSResponse,
    IPv4,
    IPv4Option,
    IPv6Extension,
    IPv6Routing,
    NDPOption,
    PacketError,
    TCPOption,
    USBPcap,
)
from tests.packets.samples import BUILD

# For every type whose header varies in size: arguments that make it long.
LONG: dict[Any, dict[str, Any]] = {
    IPv4: {"options": [IPv4Option(number=20)] * 5},
    IPv4Option: {"length": None},
    TCP: {"options": [TCPOption(number=2)] * 5},
    TCPOption: {"length": None},
    IPv6Extension: {"options": bytes(14)},
    IPv6Routing: {"data": bytes(12)},
    GRE: {"checksum": 7, "key": 8, "sequence": 9},
    USBPcap: {"header_payload": b"12345"},
}
# The field for the bytes after the header, if it is not `payload`.
PAYLOAD: dict[Any, str] = {
    IPv4Option: "data",
    TCPOption: "data",
    NDPOption: "data",
    DNSResponse: "data",
}


def cuts(cls: Any) -> list[Any]:
    """A packet with a long header, cut off at every size within the header."""
    payload = {PAYLOAD.get(cls, "payload"): b"payload"}
    whole = bytes(cls(**BUILD[cls], **LONG[cls], **payload))
    packets = []
    for size in range(len(whole) - len(b"payload")):
        try:
            packets.append(cls.parse(whole[:size]))
        except PacketError:  # not even the fixed part
            continue
    assert packets
    return packets


@pytest.mark.parametrize("cls", LONG, ids=lambda cls: cls.__name__)
def test_a_header_that_is_cut_off_does_not_swallow_a_payload(cls: Any) -> None:
    payload = PAYLOAD.get(cls, "payload")
    problem = rf"^\w+\.{payload} cannot change, because the header is cut off$"
    for packet in cuts(cls):
        with pytest.raises(PacketError, match=problem):
            packet.replace(**{payload: b"new"})
        assert packet.replace(**{payload: b""}) == packet

        # Other fields can change, and the header is still cut off after that.
        for name, value in BUILD[cls].items():
            same = packet.replace(**{name: value})
            assert bytes(same) == bytes(packet)
            with pytest.raises(PacketError, match=problem):
                same.replace(**{payload: b"new"})

        # A complete header takes a payload, in the same call or later.
        complete = packet.replace(**LONG[cls], **{payload: b"new"})
        assert getattr(complete, payload) == b"new"
        later = packet.replace(**LONG[cls]).replace(**{payload: b"two"})
        assert getattr(later, payload) == b"two"


@pytest.mark.parametrize(
    "cls",
    [cls for cls in BUILD if hasattr(cls, PAYLOAD.get(cls, "payload"))],
    ids=lambda cls: cls.__name__,
)
def test_a_new_payload_is_never_lost(cls: Any) -> None:
    payload = PAYLOAD.get(cls, "payload")
    variable = LONG.get(cls, {})
    if cls is DNS:
        variable = {"queries": [DNSQuery(qname="example.com", qtype=1)]}
    whole = bytes(cls(**BUILD[cls], **variable, **{payload: b"payload"}))
    changed = 0
    for size in range(len(whole) + 1):
        try:
            packet = cls.parse(whole[:size]).replace(**{payload: b"another"})
        except PacketError:
            continue
        changed += 1
        # Neighbour discovery options are filled up with zeros.
        assert getattr(packet, payload).rstrip(b"\0") == b"another"
    assert changed


@pytest.mark.parametrize(
    ("cls", "length"), [(IPv4, "header_length"), (TCP, "data_offset")]
)
def test_a_header_length_needs_complete_options(cls: Any, length: str) -> None:
    for packet in cuts(cls):
        if len(packet) % 4:
            with pytest.raises(PacketError, match=rf"{length} cannot be computed"):
                packet.replace(**{length: None})
        else:
            shorter = packet.replace(payload=b"new", **{length: None})
            assert shorter.payload == b"new"
            assert bytes(shorter)[20:] == bytes(packet)[20:] + b"new"
        empty = packet.replace(options=[], payload=b"new", **{length: None})
        assert (len(empty), empty.payload) == (23, b"new")


def test_a_wrong_header_length_can_still_be_built_on_purpose() -> None:
    packet = IPv4(**BUILD[IPv4], header_length=15, payload=b"new")
    assert (packet.header_length, bytes(packet)[20:]) == (15, b"new")
    assert bytes(packet.replace(payload=b"other"))[20:] == b"other"


def test_new_gre_fields_complete_the_header_in_order() -> None:
    packet = GRE.parse(bytes.fromhex("3000 0800 0000"))

    with pytest.raises(PacketError, match=r"^GRE\.sequence cannot be set, because "):
        packet.replace(sequence=9)
    assert bytes(packet.replace(key=5)) == bytes.fromhex("3000 0800 00000005")
    whole = packet.replace(key=5, sequence=9, payload=b"new")
    assert bytes(whole) == bytes.fromhex("3000 0800 00000005 00000009") + b"new"
    without = packet.replace(key=None, sequence=None, payload=b"new")
    assert bytes(without) == bytes.fromhex("0000 0800") + b"new"


@pytest.mark.parametrize("rest", ["", "ab"])
def test_a_gre_checksum_that_is_cut_off_is_not_made_up(rest: str) -> None:
    packet = GRE.parse(bytes.fromhex("8000 0800" + rest))

    changes: list[dict[str, Any]] = [{"offset": 3}, {"checksum": None}, {"key": 5}]
    for change in changes:
        with pytest.raises(PacketError, match=r"^GRE\.\w+ cannot be set, because "):
            packet.replace(**change)
    whole = packet.replace(checksum=7, offset=3, payload=b"new")
    assert bytes(whole) == bytes.fromhex("8000 0800 0007 0003") + b"new"
