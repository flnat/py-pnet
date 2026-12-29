from typing import Any

import pytest

from pnet.packet import MACAddress


def test_text_and_bytes_name_the_same_address() -> None:
    address = MACAddress("3C:52:82:aa:bb:cc")

    assert address == MACAddress(b"\x3c\x52\x82\xaa\xbb\xcc")
    assert hash(address) == hash(MACAddress("3c:52:82:aa:bb:cc"))
    assert address != MACAddress("3c:52:82:aa:bb:cd")
    assert str(address) == "3c:52:82:aa:bb:cc"
    assert repr(address) == "MACAddress('3c:52:82:aa:bb:cc')"
    assert bytes(address) == b"\x3c\x52\x82\xaa\xbb\xcc"


@pytest.mark.parametrize(
    "value",
    [
        "",
        "3c:52:82:aa:bb",
        "3c:52:82:aa:bb:cc:dd",
        "3c:52:82:aa:bb:+c",  # a sign is not a hex digit
        "3c:52:82:aa:bb:c",
        "3c-52-82-aa-bb-cc",
        "3c:52:82:aa:bb:cc ",
        "3c:52:82:aa:bb:c\u00e9",
        b"\x00" * 5,
        b"\x00" * 7,
    ],
)
def test_rejects_malformed_addresses(value: str | bytes) -> None:
    with pytest.raises(ValueError):
        MACAddress(value)


@pytest.mark.parametrize("value", [7, None, [0, 0, 0, 0, 0, 256]])
def test_rejects_other_types(value: Any) -> None:
    with pytest.raises(
        TypeError, match="^expected text like 02:00:00:00:00:01 or 6 bytes"
    ):
        MACAddress(value)
