"""Compare py-pnet with the inventory of pnet. Run with `python -m parity.check`."""

import json
import sys
import tomllib
from collections.abc import Collection, Iterator
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from pnet import packet

HERE = Path(__file__).parent
INVENTORY = json.loads((HERE / "pnet.json").read_text())
STATUS = tomllib.loads((HERE / "status.toml").read_text())


def pending(status: dict[str, Any], entry: str) -> bool:
    patterns = [pattern for epic in status["pending"].values() for pattern in epic]
    return any(fnmatchcase(entry, pattern) for pattern in patterns)


def gaps(
    inventory: dict[str, Any], status: dict[str, Any], api: Any, tested: Collection[str]
) -> Iterator[str]:
    """Yield what is neither bound, nor pending with an epic, nor excluded.

    `tested` names the classes that have a round-trip test.
    """
    excluded, renamed = status["excluded"], status["renamed"]
    known = set()

    for kind in ("packets", "aliases", "constants", "checksums", "channels"):
        for entry in inventory[kind]:
            known.add(entry)
            bound = entry in status.get(kind, {})
            if bound + pending(status, entry) + (entry in excluded) != 1:
                yield f"{entry}: must be exactly one of bound, pending or excluded"

    for entry, fields in inventory["packets"].items():
        known.update(f"{entry}.{field}" for field in fields)
        if entry not in status["packets"]:
            continue
        name = status["packets"][entry]
        cls = getattr(api, name, None)
        if cls is None:
            yield f"{entry}: pnet.packet has no {name}"
            continue
        if name not in tested:
            yield f"{entry}: {name} has no round-trip test"
        for field in fields:
            ours = renamed.get(f"{entry}.{field}", field)
            if f"{entry}.{field}" not in excluded and not hasattr(cls, ours):
                yield f"{entry}.{field}: {name} has no {ours}"

    for entry, values in inventory["constants"].items():
        known.update(f"{entry}.{name}" for name in values)
        if entry not in status["constants"]:
            continue
        enum = getattr(api, status["constants"][entry], None)
        # Our names have underscores between words and pnet's do not.
        ours = {
            name.replace("_", ""): int(value)
            for name, value in getattr(enum, "__members__", {}).items()
        }
        theirs = {
            renamed.get(f"{entry}.{name}", name).replace("_", "").upper(): value
            for name, value in values.items()
        }
        for name, value in sorted(theirs.items() ^ ours.items()):
            side = "missing" if name in theirs else "not in pnet"
            yield f"{entry}: {status['constants'][entry]} {name} = {value} is {side}"

    for entry, target in status["checksums"].items():
        cls, _, member = target.partition(".")
        if not hasattr(getattr(api, cls, None), member):
            yield f"{entry}: pnet.packet has no {target}"

    listed = [status[k] for k in ("packets", "constants", "checksums")]
    for entry in {name for names in (*listed, excluded, renamed) for name in names}:
        if entry not in known:
            yield f"{entry}: listed in status.toml, but not in pnet"
    for patterns in status["pending"].values():
        for pattern in patterns:
            if not any(fnmatchcase(entry, pattern) for entry in known):
                yield f"{pattern}: listed in status.toml, but not in pnet"


def coverage(inventory: dict[str, Any], status: dict[str, Any]) -> str:
    bound = len(status["packets"])
    waiting = sum(pending(status, entry) for entry in inventory["packets"])
    return (
        f"{bound} of {bound + waiting} packet types of pnet {inventory['version']} "
        f"bound, {waiting} pending"
    )


def main() -> int:
    from tests.packets.samples import VALID

    found = list(gaps(INVENTORY, STATUS, packet, {cls.__name__ for cls in VALID}))
    print(coverage(INVENTORY, STATUS))
    for gap in found:
        print(f"GAP {gap}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
