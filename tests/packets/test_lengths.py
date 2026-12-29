"""`replace` with new content that doesn't fit a length in the header."""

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

PAYLOADS = [
    (IPv4, "payload", "total_length", "pass total_length=None, checksum=None"),
    (IPv6, "payload", "payload_length", "pass payload_length=None"),
    (UDP, "payload", "length", "pass length=None"),
    (USBPcap, "payload", "data_length", "pass data_length=None"),
]
# Content that fits, content that doesn't, and what the error says about a parsed
# packet: how much fits, and what to pass.
CASES: list[tuple[Any, str, Any, list[Any], str, str]] = [
    # A reader stops at the end of a shorter payload, so it is fine.
    *(
        (cls, content, b"1234", [b"12345"], "at most 4 bytes", names)
        for cls, content, _, names in PAYLOADS
    ),
    (
        IPv4, "options", (IP_NOP,) * 8, [(), (IP_NOP,) * 4, (IP_NOP,) * 9],
        "5 to 8 bytes", "pass header_length=None, total_length=None, checksum=None",
    ),
    (
        TCP, "options", (TCP_NOP,) * 8, [(), (TCP_NOP,) * 4, (TCP_NOP,) * 9],
        "5 to 8 bytes", "pass data_offset=None",
    ),
    *(
        (cls, "data", b"12", [b"", b"1", b"123"], "exactly 2 bytes", "pass length=None")
        for cls in (IPv4Option, TCPOption)
    ),
    (
        NDPOption, "data", bytes(14), [bytes(6), bytes(15)],
        "7 to 14 bytes", "pass length=None",
    ),
    (
        IPv6Extension, "options", bytes(14), [bytes(6), bytes(15)],
        "7 to 14 bytes", "pass hdr_ext_len=None",
    ),
    (
        IPv6Routing, "data", bytes(12), [bytes(4), bytes(20)],
        "exactly 12 bytes", "pass hdr_ext_len=None",
    ),
    (
        USBPcap, "header_payload", b"1", [b"", b"12"],
        "exactly 1 byte", "pass header_length=None",
    ),
    (
        SLL, "link_layer_address", b"123456", [b"", b"12345", b"12345678"],
        "exactly 6 bytes", "pass link_layer_address_len=None",
    ),
    (
        SLL2, "link_layer_address", b"123456", [b"", b"12345", b"12345678"],
        "exactly 6 bytes", "pass link_layer_address_length=None",
    ),
    (
        DNSResponse, "data", b"1234", [b"", b"123", b"12345"],
        "exactly 4 bytes", "pass data_len=None",
    ),
    (
        DNS, "queries", (QUESTION,), [(), (QUESTION,) * 2],
        "exactly 1 item", "pass query_count=None",
    ),
    *(
        (
            DNS, section, (RECORD,) * 2, [(), (RECORD,), (RECORD,) * 3],
            "exactly 2 items", f"pass {count}=None",
        )
        for section, count in (
            ("responses", "response_count"),
            ("authorities", "authority_rr_count"),
            ("additional", "additional_rr_count"),
        )
    ),
]  # fmt: skip
every_case = pytest.mark.parametrize(
    ("cls", "content", "fits", "others", "room", "names"),
    CASES,
    ids=[f"{cls.__name__}.{content}" for cls, content, *_ in CASES],
)


def hint(error: PacketError) -> dict[str, Any]:
    """The arguments that the message tells to pass."""
    return dict.fromkeys(re.findall(r"(\w+)=None", str(error)))


def with_copies(*packets: Any) -> list[Any]:
    return [*packets, *pickle.loads(pickle.dumps(packets))]


def content_of(value: Any) -> Any:
    """Options as bytes, without the zeros that fill up the header."""
    if isinstance(value, bytes):
        return value.rstrip(b"\0")
    return (
        value
        if any(type(item) in (DNSQuery, DNSResponse) for item in value)
        else (item_bytes(value).rstrip(b"\0"))
    )


def test_there_is_a_case_for_every_length() -> None:
    assert {(cls, content) for cls, content, *_ in CASES} == {
        (cls, content) for cls, sizes in SIZES.items() for content in sizes
    }


@every_case
def test_content_that_does_not_fit_a_stated_length_is_an_error(
    cls: Any, content: str, fits: Any, others: list[Any], room: str, names: str
) -> None:
    fields: dict[str, Any] = BUILD[cls] | {content: fits}
    if "payload" in VALID[cls]:
        fields = {"payload": b"payload"} | fields
    length = SIZES[cls][content]
    built = cls(**fields)
    parsed = cls.parse(bytes(built))
    on_purpose = cls(**fields, **{length: getattr(built, length)})
    assert parsed == on_purpose == built
    then = THEN if cls in (TCP, UDP) else ""
    them = "them" if "," in names else "it"

    for value in others:
        with pytest.raises(PacketError) as caught:
            parsed.replace(**{content: value})
        assert str(caught.value) == (
            f"{cls.__name__}.{content} must have {room} to fit {length}: "
            f"{names} to compute {them} again{then}"
        )

        right = cls(**fields | {content: value})
        for packet in with_copies(parsed, on_purpose):
            with pytest.raises(
                PacketError, match=f"must .* to fit {length}:"
            ) as caught:
                packet.replace(**{content: value})
            assert packet.replace(**{content: value}, **hint(caught.value)) == right
            assert packet.replace(**{content: fits}) == packet
            # What the caller names is never an error.
            sizes = {name: getattr(packet, name) for name in SIZES[cls].values()}
            wrong = packet.replace(**{content: value}, **sizes)
            # The checksum of a parsed packet doesn't follow.
            kept = {"checksum": wrong.checksum} if cls is IPv4 else {}
            assert wrong == cls(**fields | sizes | kept | {content: value})
            # Now it is wrong on purpose, and the same content is no change.
            other = next((name for name in BUILD[cls] if name not in SIZES[cls]), "id")
            assert wrong.replace(**{other: getattr(wrong, other)}) == wrong
            # An address in SLL that is too short has got zeros at its end.
            if cls not in (SLL, SLL2) or len(value) > len(fits):
                assert wrong.replace(**{content: value}) == wrong

        # A length that was never passed is computed again.
        for packet in with_copies(built):
            assert packet.replace(**{content: value}) == right


@pytest.mark.parametrize(("cls", "content", "length", "_"), PAYLOADS)
def test_a_shorter_payload_is_no_error(
    cls: Any, content: str, length: str, _: str
) -> None:
    packet = cls.parse(bytes(cls(**BUILD[cls] | {content: b"1234"})))
    shorter = packet.replace(**{content: b"12"})
    assert getattr(cls.parse(bytes(shorter)), content) == b"12"
    assert getattr(shorter, length) == getattr(packet, length)


def test_new_content_is_filled_up_like_in_a_new_packet() -> None:
    for options in ([IP_NOP] * 5, [IP_NOP] * 8):
        packet = ipv4(options=[IP_NOP] * 8, payload=b"1234")
        assert packet.replace(options=options) == ipv4(
            options=options, payload=b"1234", checksum=packet.checksum
        )
    option = NDPOption.parse(bytes(NDPOption(option_type=1, data=bytes(6))))
    assert option.replace(data=b"abc") == NDPOption(option_type=1, data=b"abc")
    assert len(option.replace(data=b"abc")) == 8
    header = IPv6Extension(next_header=17, options=bytes(6), payload=b"1234")
    changed = IPv6Extension.parse(bytes(header)).replace(options=b"\1\0")
    assert changed == header.replace(options=b"\1\0")
    assert changed.payload == b"1234"
    # Building with a length that the caller names adds nothing.
    assert len(option.replace(data=b"abc", length=1)) == 5


def test_content_that_was_cut_off_can_stay() -> None:
    whole: list[tuple[Any, str, bytes]] = [
        (IPv4, "options", bytes(IPv4(**BUILD[IPv4], options=[IP_NOP] * 12))),
        (TCP, "options", bytes(TCP(**BUILD[TCP], options=[TCP_NOP] * 12))),
        (IPv4Option, "data", bytes(IPv4Option(number=7, data=b"12345678"))),
        (TCPOption, "data", bytes(TCPOption(number=7, data=b"12345678"))),
        (NDPOption, "data", bytes(NDPOption(option_type=1, data=bytes(14)))),
        (DNSResponse, "data", bytes(DNSResponse(name="a", rtype=1, data=b"12345678"))),
    ]
    for cls, content, data in whole:
        for size in (1, 2, 3, 5, 6):
            packet = cls.parse(data[:-size])
            same = packet.replace(**{content: getattr(packet, content)})
            assert bytes(same).rstrip(b"\0") == bytes(packet).rstrip(b"\0")
            with pytest.raises(PacketError, match="to fit"):
                packet.replace(**{content: getattr(packet, content)[:1]})


@pytest.mark.parametrize(
    ("cls", "length"),
    [(SLL, "link_layer_address_len"), (SLL2, "link_layer_address_length")],
)
def test_an_address_needs_no_more_than_the_header_has_room_for(
    cls: Any, length: str
) -> None:
    fields = BUILD[cls] | {"link_layer_address": b"12345678", length: 20}
    long = cls.parse(bytes(cls(**fields)))
    changed = long.replace(link_layer_address=b"abcdefgh")
    assert (changed.link_layer_address, getattr(changed, length)) == (b"abcdefgh", 20)
    with pytest.raises(PacketError, match=f"must have exactly 8 bytes to fit {length}"):
        long.replace(link_layer_address=b"abcdefg")

    # The zeros at the end of an address are a part of it.
    fields = BUILD[cls] | {"link_layer_address": b"12\0\0\0\0"}
    zeros = cls.parse(bytes(cls(**fields)))
    with pytest.raises(PacketError, match=f"must have exactly 6 bytes to fit {length}"):
        zeros.replace(link_layer_address=b"12")
    for old, new in ((b"123456", b"123456\0\0"), (b"", b"\0")):
        packet = cls.parse(bytes(cls(**BUILD[cls] | {"link_layer_address": old})))
        with pytest.raises(
            PacketError, match=f"(at most 0|exactly 6) bytes to fit {length}"
        ):
            packet.replace(link_layer_address=new)
        changed = packet.replace(link_layer_address=new, **{length: None})
        assert cls.parse(bytes(changed)).link_layer_address == new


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


def test_the_error_names_total_length_only_if_it_gets_wrong() -> None:
    fields: dict[str, Any] = {"options": [IP_NOP] * 8, "payload": b"12345678"}
    changes: dict[str, Any] = {"options": [IP_NOP] * 4}
    cases = [
        (ipv4(**fields), changes, {"header_length", "total_length", "checksum"}),
        # The header gives 4 bytes to the payload, so the size stays the same.
        (
            ipv4(**fields),
            changes | {"payload": bytes(12)},
            {"header_length", "checksum"},
        ),
        # The length was wrong before, maybe on purpose.
        (ipv4(**fields, total_length=99), changes, {"header_length", "checksum"}),
        # It ended inside the header, but doesn't with the new options.
        (
            ipv4(**fields, total_length=26),
            changes | {"payload": bytes(3)},
            {"header_length", "total_length", "checksum"},
        ),
        (
            ipv4(**fields, total_length=26),
            changes | {"payload": bytes(2)},
            {"header_length", "checksum"},
        ),
    ]
    for packet, change, names in cases:
        with pytest.raises(PacketError, match="must have 5 to 8 bytes") as caught:
            packet.replace(**change)
        assert set(hint(caught.value)) == names
        packet.replace(**change, **hint(caught.value))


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


def test_a_new_header_leaves_a_payload_that_is_too_long() -> None:
    fields: dict[str, Any] = BUILD[USBPcap] | {"payload": b"1234", "data_length": 2}
    computed = USBPcap(**fields, header_payload=b"1")
    stated = computed.replace(header_length=computed.header_length)
    changed = USBPcap(**fields, header_payload=b"2")

    for packet in with_copies(computed, stated):
        assert packet.replace(header_payload=b"2") == changed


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
    """What `replace` returns without an error has the new content and the rest."""
    sizes = SIZES.get(cls, {})
    valid = {
        name: VALID[cls][name] for name in VALID[cls] if name not in sizes.values()
    }
    parsed = cls.parse(bytes(cls(**data.draw(st.fixed_dictionaries(valid)))))
    content = data.draw(
        st.sampled_from(sorted(valid.keys() & {*sizes, "payload"}) or [""])
    )
    if not content:
        return
    value = data.draw(valid[content])
    value = tuple(value) if isinstance(value, list) else value

    def read(packet: Any) -> list[Any]:
        """The new content, and everything else apart from lengths."""
        names = sorted(valid.keys() - {content, "checksum"})
        return [
            content_of(getattr(packet, content)),
            *(getattr(packet, n) for n in names),
        ]

    numbers = sizes.values()
    right = parsed.replace(**{content: value}, **dict.fromkeys(numbers))
    changes = {
        name for name in numbers if getattr(right, name) != getattr(parsed, name)
    }
    try:
        changed = parsed.replace(**{content: value})
    except PacketError as error:
        assert sizes[content] in changes <= hint(error).keys()
        changed = parsed.replace(**{content: value}, **hint(error))
        assert changed == right.replace(
            **{name: getattr(changed, name) for name in valid}
        )
    else:
        shorter = content == "payload" and len(value) < len(parsed.payload)
        # A payload that was empty has the length 0, which stands for "unknown".
        unknown = cls is IPv6 and not parsed.payload
        assert not changes or shorter or unknown

    wanted = [content_of(value), *read(parsed)[1:]]
    assert read(cls.parse(bytes(changed))) == wanted
