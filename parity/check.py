"""Compare py-pnet with the inventory of pnet. Run with `python -m parity.check`."""

import inspect
import json
import sys
import tomllib
from collections.abc import Collection, Iterator
from fnmatch import fnmatchcase
from operator import attrgetter
from pathlib import Path
from typing import Any

import pnet.datalink
import pnet.packet
import pnet.transport

HERE = Path(__file__).parent
INVENTORY = json.loads((HERE / "pnet.json").read_text())
STATUS = tomllib.loads((HERE / "status.toml").read_text())
KINDS = ("packets", "aliases", "constants", "checksums", "channels")


def pending(status: dict[str, Any], entry: str) -> bool:
    patterns = [pattern for epic in status["pending"].values() for pattern in epic]
    return any(fnmatchcase(entry, pattern) for pattern in patterns)


def offers(target: Any, name: str) -> bool:
    """Whether a class or module has a member, or a function an argument."""
    if inspect.isroutine(target):
        return name in inspect.signature(target).parameters
    return hasattr(target, name)


def gaps(
    inventory: dict[str, Any], status: dict[str, Any], api: Any, tested: Collection[str]
) -> Iterator[str]:
    """Yield what is neither bound, nor pending with an epic, nor excluded.

    `api` is the pnet package, and `tested` names the packet classes that have
    a round-trip test.
    """
    packet = api.packet
    excluded, renamed = status["excluded"], status["renamed"]
    known = set()

    for kind in KINDS:
        for entry in inventory[kind]:
            known.add(entry)
            bound = entry in status[kind]
            if bound + pending(status, entry) + (entry in excluded) != 1:
                yield f"{entry}: must be exactly one of bound, pending or excluded"

    # An alias has the fields of the packet type that it stands for.
    types = {
        entry: (entry, status["packets"].get(entry)) for entry in inventory["packets"]
    }
    for entry, target in inventory["aliases"].items():
        origin = f"{entry.rpartition('::')[0]}::{target}"
        types[entry] = (origin, status["aliases"].get(entry))
    for entry, (origin, name) in types.items():
        fields = inventory["packets"][origin]
        known.update(f"{entry}.{field}" for field in fields)
        if name is None:
            continue
        cls = getattr(packet, name, None)
        if cls is None:
            yield f"{entry}: pnet.packet has no {name}"
            continue
        # A second name of a class shares the test of that class.
        if getattr(cls, "__name__", name) not in tested:
            yield f"{entry}: {name} has no round-trip test"
        for field in fields:
            ours = renamed.get(f"{origin}.{field}", field)
            if f"{origin}.{field}" not in excluded and not hasattr(cls, ours):
                yield f"{entry}.{field}: {name} has no {ours}"

    for entry, values in inventory["constants"].items():
        known.update(f"{entry}.{name}" for name in values)
        if entry not in status["constants"]:
            continue
        enum = getattr(packet, status["constants"][entry], None)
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
        if not hasattr(getattr(packet, cls, None), member):
            yield f"{entry}: pnet.packet has no {target}"

    for entry, members in inventory["channels"].items():
        names = [member.removesuffix("()") for member in members]
        known.update(f"{entry}.{name}" for name in names)
        if entry not in status["channels"]:
            continue
        target = status["channels"][entry]
        try:
            found = attrgetter(target)(api)
        except AttributeError:
            yield f"{entry}: pnet has no {target}"
            continue
        for name in names:
            ours = renamed.get(f"{entry}.{name}", name)
            if f"{entry}.{name}" not in excluded and not offers(found, ours):
                yield f"{entry}.{name}: {target} has no {ours}"

    listed = [status[kind] for kind in KINDS]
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
    channels: dict[str, str] = {}
    for entry in inventory["channels"]:
        family = entry.partition("::")[0]
        if pending(status, entry):
            channels[family] = "pending"
        channels.setdefault(family, "bound")
    return (
        f"{bound} of {bound + waiting} packet types of pnet {inventory['version']} "
        f"bound, {waiting} pending\n"
        f"Channels: {', '.join(map(' '.join, channels.items()))}"
    )


def main() -> int:
    from tests.packets.samples import VALID

    found = list(gaps(INVENTORY, STATUS, pnet, {cls.__name__ for cls in VALID}))
    print(coverage(INVENTORY, STATUS))
    for gap in found:
        print(f"GAP {gap}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
