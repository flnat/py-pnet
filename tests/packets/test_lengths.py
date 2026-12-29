"""`replace` with new content that goes beyond a length in the header."""

import pickle
import re
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from pnet.packet import (
    DNS,
    SLL,
    SLL2,
    TCP,
    UDP,
    VLAN,
    DNSQuery,
    DNSResponse,
    Ethernet,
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
from tests.packets.samples import BUILD, CLASSES, DESTINATION, SOURCE, VALID
from tests.packets.test_replace import SIZES, item_bytes

THEN = ", and then call with_checksum"
QUESTION = DNSQuery(qname="a", qtype=1)
RECORD = DNSResponse(name="a", rtype=1, data=b"1234")
IP_NOP = IPv4Option(number=1)
TCP_NOP = TCPOption(number=1)

# Content that fits, content that is too large, and what the error says about a
# parsed packet.
CASES: list[tuple[Any, str, Any, Any, str]] = [
    (
        IPv4, "payload", b"1234", b"12345",
        "4 bytes to fit total_length: "
        "pass total_length=None, checksum=None to compute them again",
    ),
    (
        IPv4, "options", (IP_NOP,) * 4, (IP_NOP,) * 5,
        "4 bytes to fit header_length: "
        "pass header_length=None, total_length=None, checksum=None "
        "to compute them again",
    ),
    (
        IPv6, "payload", b"1234", b"12345",
        "4 bytes to fit payload_length: pass payload_length=None to compute it again",
    ),
    (
        UDP, "payload", b"1", b"12",
        f"1 byte to fit length: pass length=None to compute it again{THEN}",
    ),
    (
        TCP, "options", (TCP_NOP,) * 4, (TCP_NOP,) * 5,
        f"4 bytes to fit data_offset: pass data_offset=None to compute it again{THEN}",
    ),
    *(
        (
            cls, "data", b"12", b"123",
            "2 bytes to fit length: pass length=None to compute it again",
        )
        for cls in (IPv4Option, TCPOption)
    ),
    (
        NDPOption, "data", bytes(6), bytes(7),
        "6 bytes to fit length: pass length=None to compute it again",
    ),
    (
        IPv6Extension, "options", bytes(6), bytes(7),
        "6 bytes to fit hdr_ext_len: pass hdr_ext_len=None to compute it again",
    ),
    (
        IPv6Routing, "data", bytes(4), bytes(12),
        "4 bytes to fit hdr_ext_len: pass hdr_ext_len=None to compute it again",
    ),
    (
        USBPcap, "header_payload", b"1", b"12",
        "1 byte to fit header_length: pass header_length=None to compute it again",
    ),
    (
        USBPcap, "payload", b"", b"1",
        "0 bytes to fit data_length: pass data_length=None to compute it again",
    ),
    (
        SLL, "link_layer_address", b"123456", b"12345678",
        "6 bytes to fit link_layer_address_len: "
        "pass link_layer_address_len=None to compute it again",
    ),
    (
        SLL2, "link_layer_address", b"123456", b"12345678",
        "6 bytes to fit link_layer_address_length: "
        "pass link_layer_address_length=None to compute it again",
    ),
    (
        DNSResponse, "data", b"1234", b"12345",
        "4 bytes to fit data_len: pass data_len=None to compute it again",
    ),
    (
        DNS, "queries", (QUESTION,), (QUESTION,) * 2,
        "1 item to fit query_count: pass query_count=None to compute it again",
    ),
    *(
        (
            DNS, section, (RECORD,) * 2, (RECORD,) * 3,
            f"2 items to fit {count}: pass {count}=None to compute it again",
        )
        for section, count in (
            ("responses", "response_count"),
            ("authorities", "authority_rr_count"),
            ("additional", "additional_rr_count"),
        )
    ),
]  # fmt: skip
every_case = pytest.mark.parametrize(
    ("cls", "content", "fits", "too_large", "message"),
    CASES,
    ids=[f"{cls.__name__}.{content}" for cls, content, *_ in CASES],
)


def hint(error: PacketError) -> dict[str, Any]:
    """The arguments that the message tells to pass."""
    return dict.fromkeys(re.findall(r"(\w+)=None", str(error)))


def with_copies(*packets: Any) -> list[Any]:
    return [*packets, *pickle.loads(pickle.dumps(packets))]


def content_of(cls: Any, value: Any) -> Any:
    """Options of IPv4 and TCP without the zeros that fill up the header."""
    if isinstance(value, bytes) or cls is DNS:
        return value
    return item_bytes(value).rstrip(b"\0")


def test_there_is_a_case_for_every_length() -> None:
    assert {(cls, content) for cls, content, *_ in CASES} == {
        (cls, content) for cls, sizes in SIZES.items() for content in sizes
    }


@every_case
def test_content_beyond_a_stated_length_is_an_error(
    cls: Any, content: str, fits: Any, too_large: Any, message: str
) -> None:
    fields: dict[str, Any] = BUILD[cls] | {content: fits}
    if "payload" in VALID[cls]:
        fields = {"payload": b"payload"} | fields
    length = SIZES[cls][content]
    built = cls(**fields)
    parsed = cls.parse(bytes(built))
    on_purpose = cls(**fields, **{length: getattr(built, length)})
    assert parsed == on_purpose == built

    with pytest.raises(PacketError) as caught:
        parsed.replace(**{content: too_large})
    assert str(caught.value) == f"{cls.__name__}.{content} must have at most {message}"

    longer = cls(**fields | {content: too_large})
    for packet in with_copies(parsed, on_purpose):
        with pytest.raises(PacketError, match=f"at most .* to fit {length}:") as caught:
            packet.replace(**{content: too_large})
        assert packet.replace(**{content: too_large}, **hint(caught.value)) == longer
        assert packet.replace(**{content: fits}) == packet
        # What the caller names is never an error.
        sizes = {name: getattr(packet, name) for name in SIZES[cls].values()}
        wrong = packet.replace(**{content: too_large}, **sizes)
        assert wrong == cls(**fields | sizes | {content: too_large})
        # Now it is wrong on purpose, and other changes leave it alone.
        other = next((name for name in BUILD[cls] if name not in SIZES[cls]), "id")
        assert wrong.replace(**{other: getattr(wrong, other)}) == wrong
        with pytest.raises(PacketError, match=f"to fit {length}:"):
            wrong.replace(**{content: too_large})

    # A length that was never passed is computed again.
    for packet in with_copies(built):
        assert packet.replace(**{content: too_large}) == longer


def ipv4(**fields: Any) -> IPv4:
    return IPv4.parse(bytes(IPv4(**BUILD[IPv4] | fields)))


def test_options_can_push_the_payload_beyond_the_length() -> None:
    packet = ipv4(payload=b"1234")
    message = r"^IPv4.options must have at most 0 bytes to fit total_length: "

    with pytest.raises(PacketError, match=message) as caught:
        packet.replace(options=[IP_NOP], header_length=None)
    assert set(hint(caught.value)) == {"total_length", "checksum"}
    # The length would end inside the header now, where `parse` ignores it.
    with pytest.raises(PacketError, match=message):
        packet.replace(options=[IP_NOP] * 8, header_length=None)

    longer = packet.replace(options=[IP_NOP], header_length=None, total_length=None)
    assert (longer.header_length, longer.total_length) == (6, 28)
    assert longer.payload == b"1234"


def test_the_error_names_the_payload_if_the_options_fit() -> None:
    packet = ipv4(options=[IP_NOP], payload=b"1234")
    message = r"^IPv4.payload must have at most 4 bytes to fit total_length: "

    with pytest.raises(PacketError, match=message):
        packet.replace(options=[IP_NOP] * 4, payload=b"12345")


def test_the_error_names_the_options_if_they_are_too_large_alone() -> None:
    packet = ipv4(payload=b"1234")
    message = r"^IPv4.options must have at most 3 bytes to fit total_length: "

    with pytest.raises(PacketError, match=message):
        packet.replace(options=[IP_NOP] * 8, payload=b"1", header_length=None)


def test_the_error_names_the_counts_of_all_sections() -> None:
    message = DNS.parse(bytes(DNS(responses=[RECORD], authorities=[RECORD])))
    records = [RECORD, RECORD]
    changes: dict[str, Any] = {
        "queries": [QUESTION], "responses": records, "authorities": records,
        "additional": records,
    }  # fmt: skip

    with pytest.raises(PacketError) as caught:
        message.replace(**changes, additional_rr_count=None)
    assert str(caught.value) == (
        "DNS.queries must have at most 0 items to fit query_count: "
        "pass query_count=None, response_count=None, authority_rr_count=None "
        "to compute them again"
    )
    changed = message.replace(**changes, additional_rr_count=None, **hint(caught.value))
    assert changed == DNS(**changes)


def test_a_length_that_says_unknown_is_no_limit() -> None:
    assert ipv4(total_length=0).replace(payload=b"new").payload == b"new"
    ipv6 = IPv6(**BUILD[IPv6], payload_length=0)
    assert ipv6.replace(payload=b"new").payload == b"new"
    assert UDP(**BUILD[UDP], length=0).replace(payload=b"new").payload == b"new"
    option = NDPOption(option_type=1, length=0)
    assert option.replace(data=b"new").data == b"new"
    for cls in (IPv4Option, TCPOption):
        assert cls(number=2, length=0).replace(data=b"new").data == b"new"

    # Here, 0 is the size of the payload.
    nothing = IPv6.parse(bytes(ipv6.replace(next_header=IPProtocol.IPV6_NO_NXT)))
    with pytest.raises(PacketError, match="at most 0 bytes to fit payload_length"):
        nothing.replace(payload=b"new")


def test_a_packet_that_was_cut_off_has_room_up_to_its_length() -> None:
    packet = IPv4.parse(bytes(ipv4(payload=bytes(100)))[:50])

    assert packet.replace(payload=bytes(100)).payload == bytes(100)
    with pytest.raises(PacketError, match="at most 100 bytes to fit total_length"):
        packet.replace(payload=bytes(101))


def test_a_length_that_is_already_wrong_allows_other_changes() -> None:
    fields: dict[str, Any] = BUILD[IPv4] | {"payload": b"12345678"}
    packet = IPv4(**fields, options=[IP_NOP], total_length=25)

    changed = packet.replace(ttl=1, next_level_protocol=6)
    assert bytes(changed)[-8:] == b"12345678"
    # Fewer options don't make it worse, although it is still too short.
    assert len(changed.replace(options=[], header_length=None)) == 28
    with pytest.raises(PacketError, match="IPv4.payload must have at most 1 byte to"):
        packet.replace(payload=b"123")


def test_a_payload_that_takes_no_room_is_no_error() -> None:
    # The header has 24 bytes, but the packet states 20 on purpose.
    fields: dict[str, Any] = BUILD[IPv4] | {"header_length": 5, "total_length": 20}
    packet = IPv4(**fields, options=[IP_NOP])

    assert packet.replace(payload=b"") == packet
    with pytest.raises(PacketError, match="IPv4.payload must have at most 0 bytes to"):
        packet.replace(payload=b"1")


def test_a_repaired_header_makes_the_length_count() -> None:
    # The options would go on after the end of the packet.
    packet = IPv4(**BUILD[IPv4], payload=b"1234", header_length=15, total_length=24)
    assert packet.replace(payload=b"12345").payload == b""

    with pytest.raises(PacketError, match="IPv4.payload must have at most 4 bytes to"):
        packet.replace(payload=b"12345", header_length=None)


def test_a_checksum_with_known_addresses_can_be_computed_again() -> None:
    fields: dict[str, Any] = BUILD[UDP] | {"payload": b"1"}
    datagram = UDP(**fields, length=9).with_checksum(SOURCE, DESTINATION)
    fields["payload"] = b"12"
    expected = UDP(**fields).with_checksum(SOURCE, DESTINATION)

    for packet, names in ((datagram, {"length"}), (datagram.replace(checksum=7), None)):
        with pytest.raises(PacketError) as caught:
            packet.replace(payload=b"12")
        assert set(hint(caught.value)) == (names or {"length", "checksum"})
        assert "with_checksum" not in str(caught.value)
        assert packet.replace(payload=b"12", **hint(caught.value)) == expected


def test_types_without_a_length_take_any_payload() -> None:
    # Up to 1500, the field of Ethernet is a length. pnet calls it `ethertype`,
    # and nothing computes it.
    frame = Ethernet.parse(bytes(12) + b"\0\4" + b"1234")
    assert frame.replace(payload=b"12345").payload == b"12345"
    tag = VLAN.parse(bytes(VLAN(ethertype=4, payload=b"1234")))
    assert tag.replace(payload=b"12345").payload == b"12345"
    message = DNS.parse(bytes(DNS(responses=[RECORD])))
    assert message.replace(payload=b"12345").payload == b"12345"


@pytest.mark.parametrize("cls", CLASSES)
@given(data=st.data())
def test_new_content_can_be_read_again(cls: Any, data: st.DataObject) -> None:
    """What `replace` returns without an error has the whole new content."""
    sizes = SIZES.get(cls, {})
    valid = {
        name: VALID[cls][name] for name in VALID[cls] if name not in sizes.values()
    }
    parsed = cls.parse(bytes(cls(**data.draw(st.fixed_dictionaries(valid)))))
    # Fewer options leave a gap in the header, which the payload falls into.
    names = [name for name in valid if name in sizes] or ["payload"]
    if names[0] not in valid:
        return
    content = data.draw(st.sampled_from(names))
    value = data.draw(valid[content])
    wanted = content_of(cls, value)

    def read(packet: Any) -> Any:
        return content_of(cls, getattr(packet, content))

    shorter = len(wanted) < len(read(parsed))

    try:
        changed = parsed.replace(**{content: value})
    except PacketError as error:
        assert content in sizes and not shorter
        wrong = {name: getattr(parsed, name) for name in sizes.values()}
        cut = cls.parse(bytes(parsed.replace(**{content: value}, **wrong)))
        try:
            assert len(read(cut)) < len(wanted)
        except PacketError:
            pass  # Without its last records, a message can be malformed.
        changed = parsed.replace(**{content: value}, **hint(error))
    else:
        if shorter and content != "payload":
            return

    again = cls.parse(bytes(changed))
    assert read(again) == wanted
    for name in valid.keys() - {content, "checksum"}:
        assert getattr(again, name) == getattr(parsed, name)
