from typing import Any

import pytest

from pnet.packet import MACAddress


class Text(str):
    pass


class Broken:
    """Looks like a sequence, and raises an error when it is read."""

    def __init__(self, error: BaseException) -> None:
        self.error = error

    def __getitem__(self, index: int) -> int:
        raise self.error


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
        "\ud800",  # half of a character, which has no UTF-8
        b"\x00" * 5,
        b"\x00" * 7,
    ],
)
def test_rejects_malformed_addresses(value: str | bytes) -> None:
    with pytest.raises(ValueError):
        MACAddress(value)


OCTETS = b"\x3c\x52\x82\xaa\xbb\xcc"


@pytest.mark.parametrize(
    "value",
    [
        Text("3c:52:82:aa:bb:cc"),
        list(OCTETS),
        tuple(OCTETS),
        bytearray(OCTETS),
        memoryview(OCTETS),
    ],
    ids=lambda value: type(value).__name__,
)
def test_accepts_other_kinds_of_text_and_bytes(value: Any) -> None:
    assert bytes(MACAddress(value)) == OCTETS


EXPECTED = "^expected text like 02:00:00:00:00:01 or 6 bytes, "


@pytest.mark.parametrize("value", [7, None, {}])
def test_rejects_other_types(value: Any) -> None:
    with pytest.raises(TypeError, match=f"{EXPECTED}got {type(value).__name__}"):
        MACAddress(value)


@pytest.mark.parametrize(
    ("item", "cause"), [(256, OverflowError), (-1, OverflowError), ("3c", TypeError)]
)
def test_rejects_items_that_are_no_bytes(item: Any, cause: type) -> None:
    text = f"{EXPECTED}but an item is not a number from 0 to 255"
    with pytest.raises(TypeError, match=text) as caught:
        MACAddress([0, 0, 0, 0, 0, item])
    assert type(caught.value.__cause__) is cause


@pytest.mark.parametrize("error", [KeyboardInterrupt(), MemoryError(), OSError()])
def test_passes_on_an_error_of_the_value_itself(error: BaseException) -> None:
    with pytest.raises(type(error)) as caught:
        MACAddress(Broken(error))
    assert caught.value is error
