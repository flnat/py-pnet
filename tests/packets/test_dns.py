"""DNS messages, which py-pnet reads itself because pnet gets them wrong."""

import random
import re
from ipaddress import IPv4Address
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from scapy.layers.dns import (
    DNS as ScapyDNS,
)
from scapy.layers.dns import (
    DNSQR,
    DNSRR,
    DNSRRMX,
    DNSRROPT,
    DNSRRSOA,
    DNSRRSRV,
    dns_compress,
)

from pnet.packet import (
    DNS,
    DNSClass,
    DNSOpcode,
    DNSQuery,
    DNSResponse,
    DNSRetcode,
    DNSType,
    PacketError,
)

EXAMPLE = b"\7example\3com\0"
QUESTION = EXAMPLE + b"\0\1\0\1"
HEADER = "0001 8100 0001 0001 0000 0000"
SECTIONS = ("queries", "responses", "authorities", "additional")


def answer(host: int, name: str = "example.com") -> DNSResponse:
    data = bytes([192, 0, 2, host])
    return DNSResponse(name=name, rtype=DNSType.A, ttl=60, data=data)


def sections(message: DNS) -> list[tuple[Any, ...]]:
    return [getattr(message, name) for name in SECTIONS]


# Known messages


def test_reads_and_builds_every_field() -> None:
    data = bytes.fromhex(
        "1234 ae b5 0001 0001 0001 0001"
        "03777777 00 001c 0003"
        "01 61 00 0001 0001 00010203 0004 c0000201"
        "00 0002 0001 00000005 0003 016200"
        "00 0029 04d0 00008000 0000"
        "7879"
    )
    fields: dict[str, Any] = {
        "id": 0x1234, "is_response": True, "opcode": 5, "is_authoritative": True,
        "is_truncated": True, "is_recursion_desirable": False,
        "is_recursion_available": True, "zero_reserved": False,
        "is_answer_authenticated": True, "is_non_authenticated_data": True,
        "rcode": DNSRetcode.SERVER_POLICY_ERROR, "query_count": 1,
        "response_count": 1, "authority_rr_count": 1, "additional_rr_count": 1,
        "queries": (DNSQuery(qname="www", qtype=DNSType.AAAA, qclass=DNSClass.CH),),
        "responses": (
            DNSResponse(name="a", rtype=1, ttl=0x10203, data=b"\xc0\0\2\1"),
        ),
        "authorities": (
            DNSResponse(name=".", rtype=DNSType.NS, ttl=5, data=b"\1b\0"),
        ),
        "additional": (
            DNSResponse(name=".", rtype=DNSType.OPT, rclass=1232, ttl=0x8000),
        ),
        "payload": b"xy",
    }  # fmt: skip
    message = DNS.parse(data)

    assert {name: getattr(message, name) for name in fields} == fields
    assert bytes(DNS(**fields)) == data


def test_reads_and_builds_a_question_and_a_record() -> None:
    query = DNSQuery.parse(QUESTION + b"rest")
    assert (query.qname, query.qtype, query.qclass) == ("example.com", 1, 1)
    assert bytes(DNSQuery(qname="example.com", qtype=1)) == QUESTION

    data = EXAMPLE + bytes.fromhex("0001 0001 0000003c 0004 c0000201")
    record = DNSResponse.parse(data)
    assert (record.name, record.rtype, record.rclass) == ("example.com", 1, 1)
    assert (record.ttl, record.data_len, record.data) == (60, 4, b"\xc0\0\2\1")
    assert bytes(answer(1)) == data


# pnet returns wrong records for each of these, or panics.
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(
            "000181000001000300000000076578616d706c6503636f6d0000010001"
            "c00c000100010000003c0004c0000201c00c000100010000003c0004c0000202"
            "c00c000100010000003c0004c0000203",
            {"responses": (answer(1), answer(2), answer(3))},
            id="one question, three answers",
        ),
        pytest.param(
            "000101000001000000000001076578616d706c6503636f6d0000010001"
            "00002904d0000080000000",
            {
                "additional": (
                    DNSResponse(name=".", rtype=DNSType.OPT, rclass=1232, ttl=0x8000),
                ),
                "payload": b"",
            },
            id="query with EDNS",
        ),
        pytest.param(
            "00008500000000010000000004686f7374056c6f63616c0000010001"
            "0000003c0004c0000201",
            {"queries": (), "responses": (answer(1, "host.local"),)},
            id="mDNS answer without a question",
        ),
        pytest.param(
            "000181000001000100000000076578616d706c6503636f6d0000010001"
            "076578616d706c6503636f6d00000100010000003c0004c0000201",
            {"responses": (answer(1),)},
            id="name that is not compressed",
        ),
        pytest.param(
            "000125000001000000000000076578616d706c6503636f6d0000060001",
            {"opcode": 4, "is_authoritative": True, "rcode": 0},
            id="NOTIFY",
        ),
        pytest.param(
            "000181090001000000000000076578616d706c6503636f6d0000010001",
            {"opcode": DNSOpcode.STANDARD_QUERY, "rcode": 9},
            id="NOTAUTH",
        ),
        pytest.param(
            "000181830001000000010000026e6f076578616d706c6503636f6d0000010001"
            "c00f000600010000003c0021"
            "026e73c00f0561646d696ec00f0000000100000002000000030000000400000005",
            {
                "rcode": DNSRetcode.RECORD_NOT_EXISTS,
                "queries": (DNSQuery(qname="no.example.com", qtype=1),),
                "responses": (),
                "authorities": (
                    DNSResponse(
                        name="example.com",
                        rtype=DNSType.SOA,
                        ttl=60,
                        data=b"\2ns" + EXAMPLE + b"\5admin" + EXAMPLE
                        + b"".join(number.to_bytes(4) for number in range(1, 6)),
                    ),
                ),
            },
            id="negative answer with SOA",
        ),
    ],
)  # fmt: skip
def test_reads_messages_that_pnet_gets_wrong(
    text: str, expected: dict[str, Any]
) -> None:
    data = bytes.fromhex(text)
    message = DNS.parse(data)

    assert {name: getattr(message, name) for name in expected} == expected
    assert bytes(message.replace()) == data


# scapy as the reference


def random_message(rng: random.Random) -> tuple[Any, list[list[Any]]]:
    """A message from scapy, and its questions and records on their own."""

    def name() -> str:
        hosts = [f"h{rng.randrange(5)}.", f"{'x' * rng.randrange(1, 64)}.", ""]
        zones = ["example.com", "sub.example.com", "example.org", "local"]
        return rng.choice(hosts) + rng.choice(zones)

    def record() -> Any:
        common = {"rrname": name(), "ttl": rng.getrandbits(32)}
        kind = rng.choice(["A", "AAAA", "NS", "CNAME", "PTR", "TXT", "MX", "SOA",
                           "SRV", "OPT"])  # fmt: skip
        if kind == "A":
            address = str(IPv4Address(rng.getrandbits(32)))
            return DNSRR(type=kind, rdata=address, **common)
        if kind == "AAAA":
            return DNSRR(
                type=kind, rdata=f"2001:db8::{rng.getrandbits(16):x}", **common
            )
        if kind == "TXT":
            return DNSRR(type=kind, rdata=[rng.randbytes(5)], **common)
        if kind == "MX":
            return DNSRRMX(preference=rng.getrandbits(16), exchange=name(), **common)
        if kind == "SOA":
            return DNSRRSOA(
                mname=name(), rname=name(), serial=rng.getrandbits(32), **common
            )
        if kind == "SRV":
            return DNSRRSRV(port=rng.getrandbits(16), target=name(), **common)
        if kind == "OPT":
            return DNSRROPT(rclass=1232)
        return DNSRR(type=kind, rdata=name(), **common)

    parts = [[DNSQR(qname=name(), qtype="A") for _ in range(rng.randrange(3))]]
    parts += [[record() for _ in range(rng.randrange(4))] for _ in range(3)]
    message = ScapyDNS(
        id=rng.getrandbits(16), qr=rng.getrandbits(1), opcode=rng.getrandbits(4),
        rcode=rng.getrandbits(4), rd=rng.getrandbits(1),
        qd=parts[0], an=parts[1], ns=parts[2], ar=parts[3],
    )  # fmt: skip
    return message, parts


def test_random_messages_match_scapy() -> None:
    rng = random.Random(4)
    compressed = 0
    for _ in range(300):
        scapy, parts = random_message(rng)
        plain, short = bytes(scapy), bytes(dns_compress(scapy))
        compressed += len(short) < len(plain)

        for data in (plain, short):
            message = DNS.parse(data)
            assert [[bytes(x) for x in part] for part in sections(message)] == [
                [bytes(x) for x in part] for part in parts
            ]
            assert (message.id, message.opcode, message.rcode, message.payload) == (
                scapy.id, scapy.opcode, scapy.rcode, b"",
            )  # fmt: skip
            assert [query.qname for query in message.queries] == [
                query.qname.decode().rstrip(".") for query in parts[0]
            ]

        built = DNS(
            id=scapy.id,
            is_response=scapy.qr == 1,
            opcode=scapy.opcode,
            rcode=scapy.rcode,
            is_recursion_desirable=scapy.rd == 1,
            queries=[DNSQuery.parse(bytes(x)) for x in parts[0]],
            **{
                name: [DNSResponse.parse(bytes(x)) for x in part]
                for name, part in zip(SECTIONS[1:], parts[1:], strict=True)
            },  # type: ignore[arg-type]
        )
        assert bytes(built).hex() == plain.hex()
    assert compressed > 200


# Names


@pytest.mark.parametrize(
    ("text", "data"),
    [
        (".", b"\0"),
        ("com", b"\3com\0"),
        ("a.b", b"\1a\1b\0"),
        (r"a\.b.c", b"\3a.b\1c\0"),
        (r"a\\b", b"\3a\\b\0"),
        (r"\000\031\127\255", b"\4\x00\x1f\x7f\xff\0"),
        ("Living Room._airplay", b"\x0bLiving Room\x08_airplay\0"),
        ("müde", b"\5m\xc3\xbcde\0"),
        (r"\195x", b"\2\xc3x\0"),
        ("x" * 63, b"\x3f" + b"x" * 63 + b"\0"),
        (".".join(["x" * 63] * 3 + ["y" * 61]),
         (b"\x3f" + b"x" * 63) * 3 + b"\x3d" + b"y" * 61 + b"\0"),
    ],
)  # fmt: skip
def test_names_are_text(text: str, data: bytes) -> None:
    query = DNSQuery(qname=text, qtype=1)

    assert bytes(query) == data + b"\0\1\0\1"
    assert query.qname == DNSQuery.parse(bytes(query)).qname == text
    record = DNSResponse(name="old.name", rtype=1, data=b"data").replace(name=text)
    assert (record.name, record.data) == (text, b"data")


@given(labels=st.lists(st.binary(min_size=1, max_size=63), max_size=3))
def test_any_name_can_be_written_as_text(labels: list[bytes]) -> None:
    name = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    text = DNSQuery.parse(name + bytes(4)).qname

    assert bytes(DNSQuery(qname=text, qtype=0, qclass=0)) == name + bytes(4)
    assert not re.search(r"[\0-\x1f\x7f]", text)


def test_a_name_may_end_in_a_dot() -> None:
    assert DNSQuery(qname="example.com.", qtype=1).qname == "example.com"


@pytest.mark.parametrize(
    "name",
    ["", "..", ".com", "a..b", "x" * 64, ".".join(["x" * 63] * 4), "a\\", r"\25",
     r"\256", r"\1x2"],
)  # fmt: skip
def test_impossible_names_are_errors(name: str) -> None:
    with pytest.raises(PacketError, match=r"^DNSQuery\.qname "):
        DNSQuery(qname=name, qtype=1)


def test_an_empty_name_is_not_the_root() -> None:
    with pytest.raises(PacketError, match='empty: the root is "."$'):
        DNSQuery(qname="", qtype=1)
    assert bytes(DNSQuery(qname=".", qtype=1))[:1] == b"\0"


def test_a_compressed_name_needs_its_message() -> None:
    for cls in (DNSQuery, DNSResponse):
        with pytest.raises(PacketError, match="only makes sense in its message"):
            cls.parse(b"\xc0\x0c" + bytes(20))
    with pytest.raises(PacketError, match="more than 255 bytes"):
        DNSQuery.parse(b"\1x" * 128 + bytes(5))


# Hostile messages


def with_name(name: bytes) -> DNS:
    """A message whose answer has this name, at offset 29."""
    record = name + bytes.fromhex("0001 0001 0000003c 0004 c0000201")
    return DNS.parse(bytes.fromhex(HEADER) + QUESTION + record)


@pytest.mark.parametrize(
    "name",
    [
        pytest.param(b"\xc0\x1d", id="points to itself"),
        pytest.param(b"\1a\xc0\x1d", id="points to its own start"),
        pytest.param(b"\xc0\x1f\xc0\x1d", id="two that point to each other"),
        pytest.param(b"\xc0\x29", id="points ahead"),
        pytest.param(b"\xff\xff", id="points out of the message"),
        pytest.param(b"\x40a\0", id="reserved kind of label"),
        pytest.param((b"\x3f" + b"x" * 63) * 4 + b"\0", id="too long"),
        pytest.param((b"\x3f" + b"x" * 63) * 3 + b"\x3b" + b"x" * 59 + b"\xc0\x0c",
                     id="too long with its pointer"),
    ],
)  # fmt: skip
def test_malformed_names_are_errors(name: bytes) -> None:
    message = with_name(name)

    assert message.queries == (DNSQuery(qname="example.com", qtype=1),)
    with pytest.raises(PacketError, match=r"DNS\.responses is malformed"):
        _ = message.responses
    # Fields before the names stay readable and can change.
    assert bytes(message.replace(id=9))[2:] == bytes(message)[2:]
    with pytest.raises(PacketError, match=r"DNS\.queries cannot change, because "):
        message.replace(queries=[])


def chain(jumps: int) -> DNS:
    """A message whose second record needs this many jumps for its name."""

    def pointer(index: int) -> bytes:
        """Points to the pointer before this one; the first one to the root."""
        return (0xC000 | (23 if index == 0 else 22 + 2 * index)).to_bytes(2)

    # The data of the first record holds the root, at offset 23, and the pointers.
    data = b"\0" + b"".join(pointer(index) for index in range(jumps - 1))
    first = b"\0" + b"\0\1\0\1" + bytes(4) + len(data).to_bytes(2) + data
    second = pointer(jumps - 1) + b"\0\1\0\1" + bytes(6)
    return DNS.parse(bytes.fromhex("0001 8100 0000 0002 0000 0000") + first + second)


def test_the_number_of_jumps_is_limited() -> None:
    assert chain(1).responses[1].name == chain(128).responses[1].name == "."
    with pytest.raises(PacketError, match=r"DNS\.responses is malformed"):
        _ = chain(129).responses


@pytest.mark.parametrize("cut", [1, 5, 15, 16, 17, 30])
def test_a_message_that_is_cut_off_is_an_error(cut: int) -> None:
    whole = bytes(with_name(b"\xc0\x0c"))
    message = DNS.parse(whole[:-cut])

    assert message.response_count == 1
    with pytest.raises(PacketError, match=r"DNS\.responses is malformed"):
        _ = message.responses
    with pytest.raises(PacketError, match=r"DNS\.payload is malformed"):
        _ = message.payload
    with pytest.raises(PacketError, match=r"DNS\.payload cannot change"):
        message.replace(payload=b"x")


@given(data=st.data())
def test_damaged_messages_give_a_value_or_packet_error(data: st.DataObject) -> None:
    scapy, _ = random_message(random.Random(data.draw(st.integers(0, 50))))
    whole = bytearray(bytes(dns_compress(scapy)))
    for _ in range(data.draw(st.integers(1, 4))):
        whole[data.draw(st.integers(0, len(whole) - 1))] = data.draw(
            st.integers(0, 255)
        )
    message = DNS.parse(whole)

    assert bytes(message.replace()) == whole
    for name in SECTIONS:
        try:
            for entry in getattr(message, name):
                assert repr(type(entry).parse(bytes(entry))) == repr(entry)
            getattr(message.replace(additional=[]), name)
        except PacketError:
            pass


# Editing


def test_the_counts_follow_the_sections() -> None:
    message = DNS(queries=[DNSQuery(qname="a", qtype=1)], responses=[answer(1)] * 2)
    assert (message.query_count, message.response_count) == (1, 2)
    longer = message.replace(responses=[answer(1)] * 3)
    assert (longer.response_count, len(longer.responses)) == (3, 3)

    # A parsed message keeps its counts, like every other length.
    parsed = DNS.parse(bytes(message))
    assert parsed.replace(responses=[answer(2)] * 2).response_count == 2
    with pytest.raises(PacketError, match="must have exactly 2 items to fit response_"):
        parsed.replace(responses=[])
    assert parsed.replace(responses=[], response_count=None) == message.replace(
        responses=[]
    )
    wrong = message.replace(response_count=7)
    assert wrong.replace(id=1).response_count == 7
    assert wrong.replace(response_count=None) == message


def test_replacing_a_section_keeps_the_others() -> None:
    messages = (random_message(random.Random(seed)) for seed in range(100))
    scapy = next(scapy for scapy, parts in messages if all(parts))
    message = DNS.parse(bytes(dns_compress(scapy)) + b"rest")
    new = DNSQuery(qname="other.example", qtype=DNSType.HTTPS)

    changed = message.replace(queries=[new], query_count=None)
    assert sections(changed) == [(new,), *sections(message)[1:]]
    assert (changed.id, changed.payload) == (message.id, b"rest")
    assert sections(message.replace(payload=b"")) == sections(message)


def test_a_section_has_at_most_65535_entries() -> None:
    query = DNSQuery(qname="a", qtype=1)
    assert DNS(queries=[query] * 65535).query_count == 65535
    with pytest.raises(PacketError, match=r"DNS\.queries has too many entries"):
        DNS(queries=[query] * 65536)


def test_a_wrong_record_can_be_built_on_purpose() -> None:
    wrong = DNSResponse(name="a", rtype=1, data_len=9, data=b"ab")
    message = DNS(responses=[wrong], additional=[answer(1)])

    assert bytes(message)[12:] == bytes(wrong) + bytes(answer(1))


def test_an_update_may_name_a_type_without_data() -> None:
    record = DNSResponse(name="a", rtype=DNSType.CNAME, rclass=255)
    assert DNS.parse(bytes(DNS(responses=[record]))).responses == (record,)


@pytest.mark.parametrize(
    ("rtype", "before", "names"),
    [
        (DNSType.NS, 0, 1), (DNSType.CNAME, 0, 1), (DNSType.PTR, 0, 1),
        (DNSType.DNAME, 0, 1), (DNSType.NSEC, 0, 1), (DNSType.SOA, 0, 2),
        (DNSType.RP, 0, 2), (DNSType.MX, 2, 1), (DNSType.AFSDB, 2, 1),
        (DNSType.KX, 2, 1), (DNSType.PX, 2, 2), (DNSType.SRV, 6, 1),
        (DNSType.SIG, 18, 1),
    ],
)  # fmt: skip
def test_names_in_data_are_written_out(rtype: int, before: int, names: int) -> None:
    def data(name: bytes) -> bytes:
        return b"\xc0" * before + (b"\1x" + name) * names + b"\xc0rest"

    fixed = rtype.to_bytes(2) + b"\0\1" + bytes(4)
    short = data(b"\xc0\x0c")
    record = b"\xc0\x0c" + fixed + len(short).to_bytes(2) + short
    message = DNS.parse(bytes.fromhex(HEADER) + QUESTION + record)

    (found,) = message.responses
    assert (found.name, found.data) == ("example.com", data(EXAMPLE))
    assert found.data_len == len(found.data)


def naptr(end: bytes) -> DNS:
    data = b"\0\1\0\2" + b"\1u" + b"\7E2U+sip" + b"\0" + end
    record = b"\xc0\x0c" + b"\0\x23\0\1" + bytes(4) + len(data).to_bytes(2) + data
    return DNS.parse(bytes.fromhex(HEADER) + QUESTION + record)


def test_the_name_in_naptr_data_comes_after_3_texts() -> None:
    (found,) = naptr(b"\xc0\x0c").responses
    assert found.rtype == DNSType.NAPTR
    assert found.data == b"\0\1\0\2" + b"\1u" + b"\7E2U+sip" + b"\0" + EXAMPLE

    with pytest.raises(PacketError, match=r"DNS\.responses is malformed"):
        _ = naptr(b"").responses


def test_other_data_stays_as_it_is() -> None:
    for rtype in (DNSType.TXT, DNSType.TA, 65535):
        record = DNSResponse(name="a", rtype=rtype, data=b"\1x\xc0\x0c")
        assert DNS.parse(bytes(DNS(responses=[record]))).responses == (record,)
