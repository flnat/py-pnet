"""Random changes with `replace` to packets of every type."""

from collections.abc import Callable
from typing import Any

import pytest
from hypothesis import given, seed
from hypothesis import strategies as st

from pnet.packet import (
    DNS,
    GRE,
    SLL,
    SLL2,
    TCP,
    UDP,
    DNSResponse,
    IPProtocol,
    IPv4,
    IPv4Option,
    IPv6,
    IPv6Extension,
    IPv6Routing,
    NDPOption,
    PacketError,
    TCPOption,
    USBPcap,
)
from tests.packets.samples import (
    CLASSES,
    DESTINATION6,
    FIELDS,
    SOURCE6,
    VALID,
    bits,
)
from tests.packets.test_build import COMPUTED, RANGES
from tests.packets.test_cut_off import PAYLOAD

# The same packets and changes in every run.
SEED = 10
MALFORMED = object()

# The fields that share a part of a GRE header, by the flag that announces it.
GRE_PARTS = {
    "checksum_present": ("checksum", "offset"),
    "key_present": ("key",),
    "sequence_present": ("sequence",),
}
# The field that holds the size of another one.
SIZES: dict[Any, dict[str, str]] = {
    IPv4: {"options": "header_length", "payload": "total_length"},
    IPv4Option: {"data": "length"},
    TCP: {"options": "data_offset"},
    TCPOption: {"data": "length"},
    IPv6: {"payload": "payload_length"},
    UDP: {"payload": "length"},
    SLL: {"link_layer_address": "link_layer_address_len"},
    SLL2: {"link_layer_address": "link_layer_address_length"},
    USBPcap: {"header_payload": "header_length", "payload": "data_length"},
    IPv6Extension: {"options": "hdr_ext_len"},
    IPv6Routing: {"data": "hdr_ext_len"},
    NDPOption: {"data": "length"},
    DNS: {
        "queries": "query_count",
        "responses": "response_count",
        "authorities": "authority_rr_count",
        "additional": "additional_rr_count",
    },
    DNSResponse: {"data": "data_len"},
}


# How much of the other field there is room for. None if there is no limit.
ROOM: dict[Any, dict[str, Callable[[Any], int | None]]] = {
    IPv4: {"options": lambda ip: max(4 * ip.header_length - 20, 0)},
    IPv4Option: {"data": lambda option: option.length - 2},
    TCP: {"options": lambda tcp: max(4 * tcp.data_offset - 20, 0)},
    TCPOption: {"data": lambda option: option.length - 2},
    IPv6: {
        "payload": lambda ip: (
            ip.payload_length
            or (0 if ip.next_header == IPProtocol.IPV6_NO_NXT else None)
        )
    },
    UDP: {"payload": lambda udp: udp.length - 8},
    SLL: {"link_layer_address": lambda sll: min(sll.link_layer_address_len, 8)},
    SLL2: {"link_layer_address": lambda sll: min(sll.link_layer_address_length, 8)},
    USBPcap: {
        "header_payload": lambda usb: max(usb.header_length - 27, 0),
        "payload": lambda usb: usb.data_length if usb.header_length >= 27 else None,
    },
    IPv6Extension: {"options": lambda header: 8 * header.hdr_ext_len + 6},
    IPv6Routing: {"data": lambda header: 8 * header.hdr_ext_len + 4},
    NDPOption: {"data": lambda option: 8 * option.length - 2},
    DNS: {
        "queries": lambda dns: dns.query_count,
        "responses": lambda dns: dns.response_count,
        "authorities": lambda dns: dns.authority_rr_count,
        "additional": lambda dns: dns.additional_rr_count,
    },
    DNSResponse: {"data": lambda record: record.data_len},
}


def item_bytes(items: Any) -> bytes:
    return b"".join(map(bytes, items))


def fill(
    cls: Any, changes: dict[str, Any], new: Any, stays: set[str]
) -> dict[str, Any]:
    """The changes with zeros that fill up the header, if its length stays."""
    changes = dict(changes)
    for content, room in ROOM.get(cls, {}).items():
        if cls in (NDPOption, IPv6Extension) and SIZES[cls][content] in stays:
            limit = room(new)
            if content in changes and limit is not None:
                if 0 <= limit - len(changes[content]) < 8:
                    changes[content] = changes[content].ljust(limit, b"\0")
    return changes


def is_misfit(
    old: Any, new: Any, passed: dict[str, Any], stays: set[str], changes: dict[str, Any]
) -> bool:
    """Whether new content doesn't fit a length that stays as it is."""
    cls = type(new)

    def raw(value: Any) -> Any:
        """Lists as bytes, with the zeros that fill up the header."""
        if isinstance(value, bytes):
            return value
        data = item_bytes(value)
        return data.ljust(-(-len(data) // 4) * 4, b"\0") if cls in (IPv4, TCP) else data

    changed = {
        name
        for name in SIZES.get(cls, {})
        if name in changes and raw(changes[name]) != raw(passed.get(name, b""))
    }
    for content, room in ROOM.get(cls, {}).items():
        if content in changed and SIZES[cls][content] in stays:
            limit = room(new)
            size = len(changes[content] if cls is DNS else raw(changes[content]))
            # A negative limit is a length that ends inside the header.
            if limit is not None and limit >= 0:
                if size > limit or size < limit and content != "payload":
                    return True
    if cls is not IPv4 or "total_length" not in stays:
        return False
    header = min(max(4 * ip.header_length, 20) for ip in (old, new))
    longer = "payload" in changed or ("options" in changed and len(new) > len(old))
    return longer and header <= new.total_length < len(new)


def strategies(cls: Any) -> dict[str, st.SearchStrategy[Any]]:
    """Values for every field, with None for those that can be computed."""
    fields = dict(VALID[cls])
    for owner, field, size in RANGES:
        if owner is cls:
            fields.setdefault(field, bits(size))
    if cls is GRE:
        fields |= {"key_present": st.booleans(), "sequence_present": st.booleans()}
    assert set(fields) == set(FIELDS[cls.__name__])
    if cls in (SLL, SLL2):
        # The header has 8 bytes for the address. Without the length, it does
        # not tell how many of them count.
        del fields[SIZES[cls]["link_layer_address"]]
    return {
        name: st.none() | values if name in COMPUTED else values
        for name, values in fields.items()
    }


def some(fields: dict[str, st.SearchStrategy[Any]]) -> st.SearchStrategy[Any]:
    """Values for one to three of the fields."""
    names = st.lists(
        st.sampled_from(sorted(fields)), min_size=1, max_size=3, unique=True
    )
    return names.flatmap(
        lambda names: st.fixed_dictionaries({name: fields[name] for name in names})
    )


def known(packet: Any) -> dict[str, Any]:
    """The fields of a parsed packet, which all count as passed."""
    values = {name: getattr(packet, name) for name in FIELDS[type(packet).__name__]}
    return {
        name: value
        for name, value in values.items()
        if value is not None and name not in GRE_PARTS
    }


def read(packet: Any, name: str) -> Any:
    try:
        return getattr(packet, name)
    except PacketError:
        return MALFORMED


def merge(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """The arguments that a packet has after a change. In GRE, a flag and its
    values replace each other."""
    old = dict(old)
    for flag, parts in GRE_PARTS.items():
        if any(name in new for name in parts):
            old.pop(flag, None)
        elif flag in new:
            for name in parts:
                if not new[flag] or (old.get(name) is None and name != "checksum"):
                    old.pop(name, None)
    return old | new


def build(cls: Any, fields: dict[str, Any], covers_addresses: bool) -> Any:
    if covers_addresses and fields.get("checksum") is None:
        fields = {name: fields[name] for name in fields if name != "checksum"}
        return cls(**fields).with_checksum(SOURCE6, DESTINATION6)
    return cls(**fields)


@pytest.mark.parametrize("cls", CLASSES)
@seed(SEED)
@given(data=st.data())
def test_a_changed_packet_equals_a_new_one(cls: Any, data: st.DataObject) -> None:
    fields = data.draw(st.fixed_dictionaries(VALID[cls]))
    # Zeros, like the padding of Ethernet, because the checksum covers them if
    # the header length is too large.
    padding = bytes(data.draw(st.integers(0, 4))) if "payload" in fields else b""
    covers_addresses = hasattr(cls, "with_checksum") and data.draw(st.booleans())
    rounds = data.draw(st.lists(some(strategies(cls)), min_size=1, max_size=4))

    built = cls(**fields)
    parsed = cls.parse(bytes(built) + padding)
    for packet, passed in ((built, fields), (parsed, known(parsed))):
        assert packet == cls(**passed)
        if covers_addresses:
            packet = packet.with_checksum(SOURCE6, DESTINATION6)
            passed = passed | {"checksum": None}
        for changes in rounds:
            changed = merge(passed, changes)
            stays = {
                name for name in passed.keys() - changes if passed[name] is not None
            }
            try:
                expected = build(cls, changed, covers_addresses)
            except PacketError:
                with pytest.raises(PacketError):
                    packet.replace(**changes)
                continue
            filled = fill(cls, changes, expected, stays)
            if is_misfit(packet, expected, passed, stays, filled):
                with pytest.raises(PacketError, match="must have .* to fit"):
                    packet.replace(**changes)
                continue
            changed |= filled
            expected = build(cls, changed, covers_addresses)
            packet, passed = packet.replace(**changes), changed
            assert packet == expected


@pytest.mark.parametrize("cls", CLASSES)
@seed(SEED)
@given(data=st.data())
def test_a_damaged_packet_keeps_or_refuses_a_change(
    cls: Any, data: st.DataObject
) -> None:
    payload, sizes = PAYLOAD.get(cls, "payload"), SIZES.get(cls, {})
    values = {
        name: strategy
        for name, strategy in VALID[cls].items()
        if name not in sizes.values()
    }
    fields = data.draw(st.fixed_dictionaries(values))
    if payload in fields:  # a short one, so that most cuts are in the header
        fields[payload] = fields[payload][:4]
    whole = bytearray(bytes(cls(**fields)))
    for _ in range(data.draw(st.integers(0, 2))):
        whole[data.draw(st.integers(0, len(whole) - 1))] = data.draw(bits(8))
    try:
        packet = cls.parse(whole[: data.draw(st.integers(0, len(whole)))])
    except PacketError:
        return

    for changes in data.draw(st.lists(some(values), min_size=1, max_size=4)):
        computed = {sizes[name]: None for name in changes if name in sizes}
        keeps_size = payload in changes.keys() & sizes and data.draw(st.booleans())
        if keeps_size:
            del computed[sizes[payload]]
        try:
            changed = packet.replace(**changes, **computed)
        except PacketError:
            continue
        for name, value in changes.items():
            found = read(changed, name)
            if found is MALFORMED:  # the change did not repair the header
                assert read(packet, name) is MALFORMED
                continue
            if name == payload and keeps_size:
                # An old size may announce less than the new payload, or more.
                assert found.startswith(value) or value.startswith(found)
                continue
            if isinstance(value, list):  # options, which zeros may follow
                assert not any(b"".join(map(bytes, found[len(value) :])))
                found = list(found[: len(value)])
            assert found == value
        packet = changed
