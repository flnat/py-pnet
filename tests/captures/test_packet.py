"""`CapturedPacket`: bytes with a time, a link type and a size."""

import copy
import io
import pickle
from collections.abc import Callable
from typing import Any, assert_type

import pytest

from pnet.packet import TCP, Ethernet
from pnet.pcap import CapturedPacket, LinkType, PcapReader
from tests.captures.files import FILE, Item, pcap

TIME = 1_700_000_000_123_456_789


def made() -> CapturedPacket:
    return CapturedPacket(b"abc", time_ns=TIME, link_type=113, original_length=1514)


def from_a_file() -> CapturedPacket:
    return next(PcapReader(io.BytesIO(FILE)))


def smaller_than_itself() -> CapturedPacket:
    """Only a file can say this."""
    return next(PcapReader(io.BytesIO(pcap([Item(1, 2, bytes(60), 40)]))))


def numbers(packet: CapturedPacket) -> tuple[int | None, int, int]:
    return packet.time_ns, packet.link_type, packet.original_length


def test_a_packet_has_what_it_was_made_of() -> None:
    packet = made()
    assert packet == b"abc"
    assert numbers(packet) == (TIME, 113, 1514)
    assert_type(packet.time_ns, int | None)
    assert_type(packet.link_type, int)
    assert_type(packet.original_length, int)


def test_the_original_length_is_that_of_the_bytes_by_default() -> None:
    segment = TCP(source=1, destination=2)
    packet = CapturedPacket(segment, time_ns=None, link_type=LinkType.ETHERNET)
    assert packet == bytes(segment)
    assert numbers(packet) == (None, 1, 20)
    assert type(packet.link_type) is int


def test_time_and_link_type_have_no_default() -> None:
    for given in ({"time_ns": TIME}, {"link_type": 1}):
        with pytest.raises(TypeError, match="missing 1 required keyword-only argument"):
            CapturedPacket(b"abc", **given)


@pytest.mark.parametrize("name", ["time_ns", "link_type", "original_length"])
def test_numbers_are_whole(name: str) -> None:
    for wrong in (1.5, "1"):
        arguments: dict[str, Any] = {"time_ns": 1, "link_type": 1, name: wrong}
        with pytest.raises(TypeError):
            CapturedPacket(b"abc", **arguments)


def test_numbers_must_fit_into_a_file() -> None:
    limits = {"link_type": (0, 2**16 - 1), "original_length": (3, 2**32 - 1)}
    for name, (smallest, largest) in limits.items():
        for value in (smallest, largest):
            arguments: dict[str, Any] = {"time_ns": -1, "link_type": 1, name: value}
            assert getattr(CapturedPacket(b"abc", **arguments), name) == value
        for value in (smallest - 1, largest + 1):
            arguments[name] = value
            with pytest.raises(ValueError) as caught:
                CapturedPacket(b"abc", **arguments)
            limit = f"must be from {smallest} to {largest}"
            assert str(caught.value) == f"{name} {limit}, got {value}"


@pytest.mark.parametrize("wrong", [5, "abc", [1, 2], None])
def test_a_packet_needs_bytes(wrong: Any) -> None:
    with pytest.raises(TypeError) as caught:
        CapturedPacket(wrong, time_ns=1, link_type=1)
    kind = type(wrong).__name__
    assert str(caught.value) == f"expected bytes or a packet, got {kind}"


@pytest.mark.parametrize("make", [made, from_a_file])
@pytest.mark.parametrize("name", ["time_ns", "link_type", "original_length"])
def test_nothing_can_be_set(make: Callable[[], CapturedPacket], name: str) -> None:
    packet = make()
    before = numbers(packet)
    with pytest.raises(AttributeError):
        setattr(packet, name, 1)
    with pytest.raises(AttributeError):
        delattr(packet, name)
    assert numbers(packet) == before


@pytest.mark.parametrize("make", [made, from_a_file])
def test_it_works_like_bytes(make: Callable[[], CapturedPacket]) -> None:
    packet = make()
    plain = bytes(packet)
    assert type(plain) is bytes and isinstance(packet, bytes)
    assert packet == plain and hash(packet) == hash(plain)
    assert type(packet[1:]) is bytes and packet[1:] == plain[1:]
    assert packet == CapturedPacket(plain, time_ns=0, link_type=0)
    if len(packet) >= 14:
        assert Ethernet.parse(packet) == Ethernet.parse(plain)


@pytest.mark.parametrize("make", [made, from_a_file, smaller_than_itself])
def test_copies_keep_everything(make: Callable[[], CapturedPacket]) -> None:
    packet = make()
    assert copy.copy(packet) is packet and copy.deepcopy(packet) is packet
    for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
        other = pickle.loads(pickle.dumps(packet, protocol))
        assert type(other) is CapturedPacket
        assert other == packet and numbers(other) == numbers(packet)


def test_repr_shows_everything() -> None:
    text = (
        "CapturedPacket(b'abc', time_ns=1700000000123456789, link_type=113, "
        "original_length=1514)"
    )
    assert repr(made()) == text
    assert numbers(eval(text)) == numbers(made())


def test_nothing_can_inherit_from_it() -> None:
    with pytest.raises(TypeError) as ours:
        type("Own", (CapturedPacket,), {})
    with pytest.raises(TypeError) as theirs:
        type("Own", (Ethernet,), {})
    message = "type 'pnet.pcap.CapturedPacket' is not an acceptable base type"
    assert str(ours.value) == message
    assert str(theirs.value) == message.replace(
        "pcap.CapturedPacket", "packet.Ethernet"
    )
