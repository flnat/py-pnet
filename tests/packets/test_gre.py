"""GRE headers, whose flags decide which fields follow."""

from itertools import product
from typing import Any

import pytest
from scapy.layers.l2 import GRE as ScapyGRE

from pnet.packet import GRE, EtherType, PacketError

# Bytes worked out by hand, next to the value of every field.
SAMPLES: list[tuple[str, dict[str, Any]]] = [
    (
        "0000 0800 7879",
        {
            "checksum_present": False,
            "routing_present": False,
            "key_present": False,
            "sequence_present": False,
            "strict_source_route": False,
            "recursion_control": 0,
            "zero_flags": 0,
            "version": 0,
            "protocol_type": EtherType.IPV4,
            "key": None,
            "sequence": None,
            "payload": b"xy",
        },
    ),
    (
        "bd a9 86dd abcd 1234 00000005 00000009 7879",
        {
            "checksum_present": True,
            "routing_present": False,
            "key_present": True,
            "sequence_present": True,
            "strict_source_route": True,
            "recursion_control": 5,
            "zero_flags": 0b10101,
            "version": 1,
            "protocol_type": EtherType.IPV6,
            "checksum": 0xABCD,
            "offset": 0x1234,
            "key": 5,
            "sequence": 9,
            "payload": b"xy",
        },
    ),
]
SOURCE_ROUTE = bytes.fromhex("4000 0800 0000 0000 0800 00 04 c0000201 00000000") + b"x"


@pytest.mark.parametrize(("text", "fields"), SAMPLES)
def test_reads_and_builds_known_bytes(text: str, fields: dict[str, Any]) -> None:
    data = bytes.fromhex(text)
    packet = GRE.parse(data)

    assert {name: getattr(packet, name) for name in fields} == fields
    assert bytes(GRE(**fields)) == data


@pytest.mark.parametrize("payload", [b"", b"odd", b"even"])
@pytest.mark.parametrize(
    ("checksum", "key", "sequence"),
    list(product([False, True], [None, 7], [None, 0])),
)
def test_every_combination_matches_scapy(
    checksum: bool, key: int | None, sequence: int | None, payload: bytes
) -> None:
    packet = GRE(
        protocol_type=0x800,
        checksum_present=checksum,
        key=key,
        sequence=sequence,
        payload=payload,
    )
    expected = ScapyGRE(
        proto=0x800,
        chksum_present=checksum,
        key_present=key is not None,
        key=key,
        seqnum_present=sequence is not None,
        sequence_number=sequence,
    )
    assert bytes(packet).hex() == bytes(expected / payload).hex()

    parsed = GRE.parse(bytes(packet))
    assert (parsed.key, parsed.sequence, parsed.payload) == (key, sequence, payload)
    assert (parsed.checksum is None, parsed.offset) == (
        not checksum,
        0 if checksum else None,
    )
    # Every other combination can be reached from this one.
    for other in product([False, True], [None, 8], [None, 1]):
        fields: dict[str, Any] = dict(
            zip(("checksum_present", "key", "sequence"), other, strict=True)
        )
        new = GRE(protocol_type=0x800, payload=payload, **fields)
        assert packet.replace(**fields) == new
        if other[0]:  # a parsed packet keeps the checksum it came with
            fields["checksum"] = None
        assert parsed.replace(**fields) == new


def test_a_flag_alone_adds_or_removes_the_field() -> None:
    packet = GRE(protocol_type=0x800, key_present=True, sequence_present=True)
    assert (packet.key, packet.sequence) == (0, 0)

    packet = packet.replace(key=5, sequence=9).replace(key_present=False)
    assert (packet.key, packet.sequence) == (None, 9)


def test_the_checksum_follows_the_payload_until_it_is_passed() -> None:
    packet = GRE(protocol_type=0x800, checksum_present=True, payload=b"one")
    new = GRE(protocol_type=0x800, checksum_present=True, payload=b"three")
    assert packet.replace(payload=b"three") == new
    assert GRE(protocol_type=0x800, checksum=None, payload=b"one") == packet

    parsed = GRE.parse(bytes(packet)).replace(payload=b"three")
    assert parsed.checksum == packet.checksum
    assert parsed.replace(checksum=None) == new
    assert packet.replace(checksum=7).replace(payload=b"three").checksum == 7
    # An offset needs a checksum before it.
    assert GRE(protocol_type=0x800, offset=3).checksum_present


@pytest.mark.parametrize("key", [None, 7])
def test_an_offset_adds_a_computed_checksum_to_a_parsed_packet(key: int | None) -> None:
    def build(**fields: Any) -> GRE:
        return GRE(protocol_type=0x800, key=key, payload=b"abc", **fields)

    parsed = GRE.parse(bytes(build()))
    expected = build(offset=3)
    assert parsed.replace(offset=3) == expected
    assert parsed.replace(offset=3, checksum=None) == expected
    assert parsed.replace(offset=3, checksum=5) == build(offset=3, checksum=5)
    # Like any other field, a checksum that is already there stays.
    for checksum in (None, 5):
        packet = build(checksum=checksum)
        changed = GRE.parse(bytes(packet)).replace(offset=3)
        assert (changed.offset, changed.checksum) == (3, packet.checksum)
    # A checksum that was passed and removed is gone.
    removed = build(checksum=5).replace(checksum_present=False)
    assert removed.replace(offset=3) == expected
    assert removed.replace(checksum_present=True) == build(checksum=None)


@pytest.mark.parametrize(
    ("fields", "field"),
    [
        ({"key_present": False, "key": 5}, "key"),
        ({"key_present": True, "key": None}, "key"),
        ({"sequence_present": False, "sequence": 5}, "sequence"),
        ({"checksum_present": False, "checksum": 5}, "checksum"),
        ({"checksum_present": False, "checksum": None}, "checksum"),
        ({"checksum_present": False, "offset": 5}, "offset"),
    ],
)
def test_a_flag_and_its_field_must_agree(fields: dict[str, Any], field: str) -> None:
    with pytest.raises(PacketError, match=rf"^GRE\.{field} contradicts \w+_present$"):
        GRE(protocol_type=0x800, **fields)


def test_source_routes_are_not_supported() -> None:
    packet = GRE.parse(SOURCE_ROUTE)

    assert (packet.routing_present, packet.protocol_type) == (True, 0x800)
    with pytest.raises(PacketError, match=r"GRE\.payload is malformed"):
        _ = packet.payload
    assert bytes(packet.replace(protocol_type=0x86DD))[4:] == SOURCE_ROUTE[4:]
    changes: list[dict[str, Any]] = [
        {"payload": b"x"}, {"key": 5}, {"checksum": 5}, {"offset": 5},
        {"checksum": None}, {"checksum_present": True}, {"routing_present": False},
    ]  # fmt: skip
    for change in changes:
        with pytest.raises(PacketError, match="source routes are not supported"):
            packet.replace(**change)
    with pytest.raises(PacketError, match="source routes are not supported"):
        GRE(protocol_type=0x800, routing_present=True)


def test_pptp_keeps_its_acknowledgement_number_in_the_payload() -> None:
    packet = GRE.parse(bytes.fromhex("3081880b 00040001 00000003 00000002 44415441"))

    assert (packet.version, packet.key, packet.sequence) == (1, 0x00040001, 3)
    assert packet.payload == b"\0\0\0\2DATA"


def test_a_field_that_is_cut_off_is_malformed() -> None:
    packet = GRE.parse(bytes.fromhex("2000 0800 0000"))

    assert packet.key_present
    with pytest.raises(PacketError, match=r"GRE\.key is malformed"):
        _ = packet.key
    with pytest.raises(PacketError):
        packet.replace(key=5)
    assert packet.payload == b""
