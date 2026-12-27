import json
from enum import IntEnum, IntFlag
from pathlib import Path

import pytest

from py_pnet import packet

# Copied from the source of pnet 0.35.0.
PNET = json.loads(Path(__file__).with_name("pnet_constants.json").read_text())


@pytest.mark.parametrize("name", PNET)
def test_has_every_pnet_constant(name: str) -> None:
    enum: type[IntEnum | IntFlag] = getattr(packet, name)
    ours = {
        member.replace("_", ""): int(value)
        for member, value in enum.__members__.items()
    }

    assert ours == {
        member.replace("_", "").upper(): value for member, value in PNET[name].items()
    }
