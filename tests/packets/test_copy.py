"""Copies and pickles of packets and addresses."""

import copy
import multiprocessing
import pickle
import random
from collections.abc import Callable
from dataclasses import asdict, dataclass
from io import BytesIO
from ipaddress import ip_address
from typing import Any

import pytest
from hypothesis import given, seed
from hypothesis import strategies as st
from scapy.layers.dns import dns_compress

from pnet._core import _load_packet
from pnet.datalink import Fanout, FanoutType, interfaces
from pnet.packet import (
    DNS,
    GRE,
    TCP,
    UDP,
    DNSQuery,
    DNSResponse,
    ICMPv6,
    ICMPv6RouterSolicit,
    IPv4,
    IPv4Option,
    IPv6Extension,
    IPv6Routing,
    MACAddress,
    NDPOption,
    PacketError,
    TCPOption,
    USBPcap,
)
from tests.packets.samples import (
    BUILD,
    CLASSES,
    DESTINATION6,
    SOURCE,
    SOURCE6,
    VALID,
    bits,
    macs,
)
from tests.packets.test_build import COMPUTED
from tests.packets.test_dns import random_message
from tests.packets.test_replace import SEED, some, strategies

PROTOCOLS = range(pickle.HIGHEST_PROTOCOL + 1)
WRITTEN_OUT = "(names written out)"

type Recipe = tuple[int, list[int], list[str], tuple[Any, Any] | None, bool]


def state(packet: Any) -> tuple[bytes, Recipe | None]:
    """Everything that a packet consists of."""
    _, (cls, data, recipe) = packet.__reduce__()
    assert cls is type(packet)
    if recipe is not None:
        size, parts, computed, addresses, cut_off = recipe
        recipe = (size, parts, sorted(computed), addresses, cut_off)
    return data, recipe


def outcome(change: Callable[[], Any]) -> Any:
    try:
        return state(change())
    except PacketError as error:
        return str(error)


def pickled(value: Any, protocol: int = pickle.DEFAULT_PROTOCOL) -> Any:
    return pickle.loads(pickle.dumps(value, protocol))


@st.composite
def packets(draw: st.DrawFn, cls: Any) -> Any:
    """Built and parsed packets. Some are damaged, cut off or changed."""
    packet = cls(**draw(st.fixed_dictionaries({}, optional=VALID[cls])) | BUILD[cls])
    if draw(st.booleans()):
        data = bytearray(bytes(packet))
        for _ in range(draw(st.integers(0, 2))):
            data[draw(st.integers(0, len(data) - 1))] = draw(bits(8))
        whole = draw(st.booleans())
        size = len(data) if whole else draw(st.integers(0, len(data)))
        try:
            packet = cls.parse(data[:size])
        except PacketError:
            packet = cls.parse(bytes(packet))
    if hasattr(cls, "with_checksum") and draw(st.booleans()):
        packet = packet.with_checksum(SOURCE6, DESTINATION6)
    for changes in draw(st.lists(some(strategies(cls)), max_size=2)):
        try:
            packet = packet.replace(**changes)
        except PacketError:
            continue
    return packet


@pytest.mark.parametrize("cls", CLASSES)
@seed(SEED)
@given(data=st.data())
def test_a_copy_is_like_the_original(cls: Any, data: st.DataObject) -> None:
    packet = data.draw(packets(cls))
    changes = data.draw(some(strategies(cls)))

    assert copy.copy(packet) is copy.deepcopy(packet) is packet
    for protocol in PROTOCOLS:
        other = pickled(packet, protocol)
        assert type(other) is cls and other == packet and hash(other) == hash(packet)
        assert state(other) == state(packet)
    assert outcome(lambda: other.replace(**changes)) == outcome(
        lambda: packet.replace(**changes)
    )


WRONG_RECORD = DNSResponse(name="a", rtype=5, data_len=900, data=b"\xc0\x0c")


@pytest.mark.parametrize("seed", range(40))
def test_messages_with_compressed_names_are_like_the_original(seed: int) -> None:
    whole = bytes(dns_compress(random_message(random.Random(seed))[0]))
    message = DNS.parse(whole + b"rest")
    changes: list[dict[str, Any]] = [
        {"id": 7}, {"query_count": None}, {"response_count": 9},
        {"queries": [DNSQuery(qname="other.example", qtype=1)] * 3},
        {"responses": [WRONG_RECORD] * 2, "response_count": None},
        {"additional_rr_count": None}, {"payload": b""},
    ]  # fmt: skip
    for change in changes:
        copied = outcome(lambda: pickled(message).replace(**change))  # noqa: B023
        assert copied == outcome(lambda: message.replace(**change))  # noqa: B023
        try:
            message = message.replace(**change)
        except PacketError:
            continue
        assert state(pickled(message)) == state(message)


@pytest.mark.parametrize(
    "address", ["fe80::1%eth0", "::ffff:192.0.2.1", "::", "2001:db8::1", "192.0.2.1"]
)
def test_the_addresses_of_a_checksum_stay_equal(address: str) -> None:
    peer = ip_address(address)
    packet = UDP(**BUILD[UDP]).with_checksum(peer, peer)
    other = pickled(packet)
    assert state(other) == state(packet)
    assert other.replace(payload=b"1") == packet.replace(payload=b"1")


def test_a_pickle_names_only_this_package() -> None:
    names = set()

    class Unpickler(pickle.Unpickler):
        def find_class(self, module: str, name: str) -> Any:
            names.add(f"{module}.{name}")
            return super().find_class(module, name)

    packet = UDP(**BUILD[UDP]).with_checksum(SOURCE6, DESTINATION6)
    values: list[Any] = [
        packet,
        UDP.parse(bytes(packet)),
        MACAddress("02:00:00:00:00:01"),
        Fanout(1, FanoutType.LB),
        *interfaces(),
    ]
    # In older protocols, Python adds names of its own.
    for protocol in range(4, pickle.HIGHEST_PROTOCOL + 1):
        assert Unpickler(BytesIO(pickle.dumps(values, protocol))).load() == values
    assert names == {
        "pnet._core._load_packet", "pnet._core._load_interface",
        "pnet.packet.UDP", "pnet.packet.MACAddress", "pnet.datalink.Fanout",
    }  # fmt: skip


@dataclass
class Received:
    packet: IPv4
    source: MACAddress
    options: list[IPv4Option]


def test_works_in_a_dataclass() -> None:
    option = IPv4Option(number=20, data=b"\0\0")
    packet = IPv4(**BUILD[IPv4], options=[option], payload=b"payload")
    source = MACAddress("02:00:00:00:00:01")
    fields = asdict(Received(packet, source, [option]))
    assert fields == {"packet": packet, "source": source, "options": [option]}


def test_packets_go_to_another_process_and_back() -> None:
    sent = [cls(**BUILD[cls]) for cls in CLASSES]
    # A new process, which does not share the memory of this one.
    with multiprocessing.get_context("spawn").Pool(1) as pool:
        assert pool.map(copy.copy, sent) == sent


@given(address=macs)
def test_addresses_can_be_copied(address: MACAddress) -> None:
    assert copy.copy(address) is copy.deepcopy(address) is address
    for protocol in PROTOCOLS:
        assert pickled(address, protocol) == address


# Wrong data


def load(cls: Any, data: Any, recipe: Any) -> Any:
    return _load_packet(cls, data, recipe)


QUERY = bytes(DNSQuery(qname="a.b", qtype=1))
RECORD = bytes(DNSResponse(name="a.b", rtype=1, data=b"1234"))
COUNTS = [
    "query_count", "response_count", "authority_rr_count", "additional_rr_count",
]  # fmt: skip


def dns(queries: int, responses: int, *sections: bytes) -> bytes:
    counts = b"".join(count.to_bytes(2) for count in (queries, responses, 0, 0))
    return b"\0\0\0\0" + counts + b"".join(sections)


IPV4 = bytes(IPv4(**BUILD[IPv4], payload=b"payload"))
UDP_PACKET = bytes(UDP(**BUILD[UDP]))
V4, V6 = SOURCE, SOURCE6
ROUTER_SOLICIT = bytes(ICMPv6RouterSolicit(options=[NDPOption(option_type=1)]))

DAMAGED: dict[str, tuple[Any, bytes, Any]] = {
    "too few bytes for parse": (IPv4, IPV4[:19], None),
    "too few bytes": (IPv4, IPV4[:19], (0, [], [], None, False)),
    "a header larger than the packet": (IPv4, IPV4, (8, [], [], None, False)),
    "a header of impossible size": (IPv4, IPV4, (3, [], [], None, False)),
    "too many options": (IPv4, IPV4 + bytes(99), (44, [], [], None, False)),
    "options that are not announced": (
        GRE, bytes(12), (4, [], [], None, False),
    ),
    "a cut after more parts than announced": (
        GRE, bytes(12), (8, [], [], None, True),
    ),
    "a payload after a cut": (IPv4, IPV4, (4, [], [], None, True)),
    "a cut without a reason": (UDP, UDP_PACKET, (0, [], [], None, True)),
    "a wrong size that was computed": (
        IPv4, IPV4 + b"1", (0, [], ["total_length"], None, False),
    ),
    "a wrong checksum that was computed": (
        IPv4, b"\x46" + IPV4[1:], (0, [], ["checksum"], None, False),
    ),
    "a computed field that is not computed": (
        IPv4, IPV4, (0, [], ["ttl"], None, False),
    ),
    "a computed field that does not exist": (
        IPv4, IPV4, (0, [], [WRITTEN_OUT], None, False),
    ),
    "a computed field twice": (
        IPv4, IPV4, (0, [], ["checksum", "checksum"], None, False),
    ),
    "sections in another type": (IPv4, IPV4, (0, [0, 0, 0, 0], [], None, False)),
    "addresses without a checksum over them": (
        IPv4, IPV4, (0, [], [], (V4, V4), False),
    ),
    "addresses of two versions": (UDP, UDP_PACKET, (0, [], [], (V4, V6), False)),
    "addresses of the wrong version": (
        ICMPv6, bytes(8), (0, [], [], (V4, V4), False),
    ),
    "text in place of addresses": (
        UDP, UDP_PACKET, (0, [], [], (V4, "text"), False),
    ),
    "an address with a scope": (
        UDP, UDP_PACKET, (0, [], [], (V6, "fe80::1%eth0"), False),
    ),
    "a checksum over too many bytes": (
        UDP, UDP_PACKET + bytes(1 << 16), (0, [], [], (V4, V4), False),
    ),
    "a checksum for other addresses": (
        UDP, UDP_PACKET, (0, [], ["checksum"], (V4, V4), False),
    ),
    "bytes after a neighbour discovery option": (
        NDPOption, bytes(16), (6, [], [], None, False),
    ),
    "bytes after the options": (
        ICMPv6RouterSolicit, ROUTER_SOLICIT, (0, [], [], None, False),
    ),
    "bytes after a question": (DNSQuery, QUERY + b"1", (0, [], [], None, False)),
    "data in a 1-byte option": (TCPOption, b"\1\1", (0, [], [], None, False)),
    "a length in a 1-byte option": (TCPOption, b"\1\1", (1, [], [], None, False)),
    "an option without its length": (TCPOption, b"\2", (0, [], [], None, False)),
    "a name that does not end": (DNSQuery, b"\3ab", (0, [], [], None, False)),
    "a compressed name": (DNSQuery, b"\xc0\x0c\0\1\0\1", (0, [], [], None, False)),
    "too few sections": (DNS, dns(1, 0, QUERY), (9, [9], [], None, False)),
    "too many sections": (DNS, dns(1, 0, QUERY), (9, [9, 0, 0, 0, 0], [], None, False)),
    "sections that are too small": (
        DNS, dns(1, 0, QUERY), (9, [0, 0, 0, 0], [], None, False),
    ),
    "a built question with a compressed name": (
        DNS, dns(1, 0, b"\xc0\x0c\0\1\0\1"),
        (6, [6, 0, 0, 0], [WRITTEN_OUT], None, False),
    ),
    "no sections": (DNS, dns(1, 0, QUERY), (9, [], [], None, False)),
    "no sections, but a count": (DNS, dns(9, 0), (0, [], COUNTS[:1], None, False)),
    "sections of another size": (
        DNS, dns(1, 0, QUERY), (9, [9, 1, 0, 0], [], None, False),
    ),
    "sections of impossible size": (
        DNS, dns(1, 0, QUERY),
        (9, [9, (1 << 64) - 1, 1, 0], [], None, False),
    ),
    "a part of a question": (
        DNS, dns(1, 0, QUERY), (5, [5, 0, 0, 0], [], None, False),
    ),
    "a part of a built question": (
        DNS, dns(1, 0, QUERY), (5, [5, 0, 0, 0], [WRITTEN_OUT], None, False),
    ),
    "a record as a question": (
        DNS, dns(1, 0, RECORD), (19, [19, 0, 0, 0], [], None, False),
    ),
    "a built section with a compressed name": (
        DNS, dns(0, 1, b"\xc0\x0c", RECORD),
        (21, [0, 21, 0, 0], [WRITTEN_OUT], None, False),
    ),
    "a wrong number of questions": (
        DNS, dns(2, 0, QUERY),
        (9, [9, 0, 0, 0], [WRITTEN_OUT, *COUNTS], None, False),
    ),
    "too many records": (
        DNS, dns(0, 2, RECORD),
        (19, [0, 19, 0, 0], [WRITTEN_OUT, *COUNTS], None, False),
    ),
    "a cut-off message": (DNS, dns(1, 0, QUERY), (0, [0, 0, 0, 0], [], None, True)),
    "a cut-off message with more questions": (
        DNS, dns(1, 0, QUERY * 2),
        (2 * len(QUERY), [2 * len(QUERY), 0, 0, 0], [WRITTEN_OUT], None, True),
    ),
}  # fmt: skip


@pytest.mark.parametrize(("cls", "data", "recipe"), DAMAGED.values(), ids=DAMAGED)
def test_refuses_what_cannot_be_made(cls: Any, data: bytes, recipe: Any) -> None:
    with pytest.raises(PacketError):
        load(cls, data, recipe)


DAMAGE = (
    "IPv4 cannot be loaded, because the pickle is damaged "
    "or comes from another version of py-pnet"
)


@pytest.mark.parametrize(
    "recipe",
    [
        5, "text", (0, [], [], None), (-1, [], [], None, False),
        (1 << 70, [], [], None, False), ("1", [], [], None, False),
        (0, 5, [], None, False), (0, [-1], [], None, False),
        (0, "text", [], None, False), (0, [], 5, None, False),
        (0, [], "text", None, False), (0, [], [5], None, False),
        (0, [], ["\ud800"], None, False), (0, [], [], 5, False),
        (0, [], [], (5, 5), False), (0, [], [], (V4,), False),
        (0, [], [], None, 5),
    ],
)  # fmt: skip
def test_a_recipe_of_the_wrong_form_is_damaged(recipe: Any) -> None:
    with pytest.raises(PacketError, match=f"^{DAMAGE}$") as caught:
        load(IPv4, IPV4, recipe)
    assert caught.value.__cause__ is None  # it would name a type from Rust


def test_other_wrong_types_are_type_errors() -> None:
    with pytest.raises(TypeError, match="^a bytes-like object is required, not 'str'"):
        load(IPv4, "text", None)
    with pytest.raises(TypeError, match="^'int' object is not an instance of 'type'"):
        load(5, IPV4, None)
    with pytest.raises(AttributeError, match="^type object 'int' has no attribute"):
        load(int, IPV4, None)


@pytest.mark.parametrize("error", [KeyboardInterrupt(), MemoryError()])
def test_passes_on_an_error_of_the_recipe_itself(error: BaseException) -> None:
    class Size:
        def __index__(self) -> int:
            raise error

    with pytest.raises(type(error)) as caught:
        load(IPv4, IPV4, (Size(), [], [], None, False))
    assert caught.value is error


# The classes that accept a wrong length for the variable part of the header:
# the length with its largest value, the variable part with a way to fill it,
# and the largest size that the length can announce.
LENGTHS: dict[Any, tuple[str, int, str, Callable[[int], Any], int]] = {
    IPv4: ("header_length", 15, "options", lambda n: [IPv4Option(number=1)] * n, 40),
    TCP: ("data_offset", 15, "options", lambda n: [TCPOption(number=1)] * n, 40),
    IPv6Extension: ("hdr_ext_len", 255, "options", bytes, 2046),
    IPv6Routing: ("hdr_ext_len", 255, "data", bytes, 2044),
    USBPcap: ("header_length", 65535, "header_payload", bytes, 65508),
    NDPOption: ("length", 255, "data", bytes, 2038),
}


@pytest.mark.parametrize("cls", LENGTHS, ids=lambda cls: cls.__name__)
@pytest.mark.parametrize("cut_off", [False, True])
def test_loads_exactly_the_sizes_that_can_be_made(cls: Any, cut_off: bool) -> None:
    length, largest, extension, items, limit = LENGTHS[cls]
    wrong: dict[str, Any] = {length: 1}
    header = bytes(cls(**BUILD[cls], **{length: largest}, **{extension: items(0)}))

    def make(size: int) -> list[Callable[[], Any]]:
        """Packets whose length is wrong and whose variable part has this size."""
        content = {extension: items(size)}
        if cls is IPv4:
            content["total_length"] = None
        if cut_off:
            return [
                lambda: cls.parse(header + bytes(size)).replace(**wrong),
                lambda: cls.parse(header).replace(**wrong, **content),
            ]
        return [lambda: cls(**BUILD[cls], **wrong, **content)]

    loaded = []
    for size in [*range(50), *range(limit - 5, limit + 6)]:
        possible = False
        for way in make(size):
            try:
                data, made = state(way())
            except PacketError:
                continue
            if made is not None and (made[0], made[4]) == (size, cut_off):
                assert state(load(cls, data, made)) == (data, made)
                loaded.append(size)
                possible = True
        if not possible:
            data = bytes(cls.parse(header).replace(**wrong)) + bytes(size)
            with pytest.raises(PacketError):
                load(cls, data, (size, [], [], None, cut_off))
    assert loaded


@pytest.mark.parametrize("cls", CLASSES)
@seed(SEED)
@given(data=st.data())
def test_a_random_change_is_refused_or_harmless(cls: Any, data: st.DataObject) -> None:
    whole, recipe = state(data.draw(packets(cls)))
    old = recipe or (0, [], [], None, False)
    address = st.sampled_from([V4, V6])
    names = st.sampled_from(sorted(COMPUTED | {WRITTEN_OUT, "ttl"}))
    size = st.integers(0, 50) | st.integers(0, (1 << 64) - 1)
    changed = (
        data.draw(st.just(old[0]) | size),
        data.draw(st.just(old[1]) | st.lists(size, max_size=5)),
        data.draw(st.just(old[2]) | st.lists(names, max_size=4)),
        data.draw(st.just(old[3]) | st.none() | st.tuples(address, address)),
        data.draw(st.just(old[4]) | st.booleans()),
    )
    whole = data.draw(
        st.just(whole)
        | st.binary(max_size=60)
        | st.integers(0, len(whole)).map(lambda end: whole[:end])
        | st.binary(max_size=9).map(lambda more: whole + more)
    )
    try:
        packet = load(cls, whole, changed)
    except PacketError:
        return

    assert state(packet) == (whole, (*changed[:2], sorted(changed[2]), *changed[3:]))
    assert state(pickled(packet)) == state(packet)
    outcome(lambda: packet.replace(**data.draw(some(strategies(cls)))))
