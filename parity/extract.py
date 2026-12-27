"""Write everything that pnet offers to `pnet.json`, read from its source.

Cargo finds the source of the pinned release, so the list cannot drift from
the version that py-pnet builds against.
"""

import json
import re
import subprocess
from collections.abc import Iterator
from itertools import pairwise
from pathlib import Path
from typing import Any

INVENTORY = Path(__file__).with_name("pnet.json")
NOISE = re.compile(r'//[^\n]*|/\*.*?\*/|b?"(?:\\.|[^"\\])*"', re.DOTALL)
CLOSING = {"{": "}", "(": ")", "[": "]"}

type Item = tuple[str, str, str, list[str]]


def sources() -> dict[str, tuple[str, Path]]:
    """The version and source directory of each pnet crate."""
    command = ["cargo", "metadata", "--locked", "--format-version", "1"]
    result = subprocess.run(command, capture_output=True, text=True, check=True)
    return {
        package["name"]: (
            package["version"],
            Path(package["manifest_path"]).parent / "src",
        )
        for package in json.loads(result.stdout)["packages"]
    }


def tokens(path: Path) -> list[str]:
    return re.findall(r"\w+|::|->|[^\s\w]", NOISE.sub(" ", path.read_text()))


def end(code: list[str], start: int) -> int:
    """The index after the bracket that closes the one at `start`."""
    opening, closing, depth = code[start], CLOSING[code[start]], 0
    for index in range(start, len(code)):
        depth += (code[index] == opening) - (code[index] == closing)
        if depth == 0:
            return index + 1
    raise ValueError(f"unclosed {opening}")


def items(code: list[str], path: str) -> Iterator[Item]:
    """Yield (kind, path, attributes, body) for each item outside of tests."""
    index, attributes, public = 0, "", False
    while index < len(code):
        token = code[index]
        if token == "#":
            start = code.index("[", index)
            index = end(code, start)
            attributes += "".join(code[start:index])
            continue
        if token == "pub":
            public = True
            index += 1
            continue
        if token in ("mod", "struct", "enum", "const", "fn", "type", "impl", "trait"):
            stop = index
            while code[stop] not in "{;":
                stop = end(code, stop) if code[stop] in "([" else stop + 1
            stop = end(code, stop) if code[stop] == "{" else stop + 1
            whole, name = code[index:stop], code[index + 1]
            body = whole[whole.index("{") + 1 : -1] if "{" in whole else whole
            if "cfg(test)" in attributes or "[test]" in attributes:
                pass
            elif token == "mod" and "{" in whole:
                yield from items(body, f"{path}::{name}")
            elif token == "impl":
                target = whole[: whole.index("{")]
                if "for" not in target and "<" not in target:
                    yield from items(body, f"{path}::{name}")
            elif public or "packet]" in attributes:
                yield token, f"{path}::{name}", attributes, body
            index = stop
        elif token in CLOSING:
            index = end(code, index)
        else:
            index += 1
        if token not in ("(", "unsafe", "extern"):
            attributes, public = "", False


def members(body: list[str]) -> list[str]:
    """Names of the fields of a struct, or of the variants of an enum."""
    names, index, expected = [], 0, True
    while index < len(body):
        token = body[index]
        if token == "#":
            index = end(body, index + 1)
            continue
        if expected and token != "pub":
            names.append(token)
            expected = False
        if token == "<":  # a generic type, which may hold commas
            while body[index] != ">":
                index += 1
        expected = expected or token == ","
        index = end(body, index) if token in CLOSING else index + 1
    return names


def variants(code: list[str], name: str) -> dict[str, int]:
    """The numbers of an enum, from the function that turns it into bytes."""
    head = ["impl", "PrimitiveValues", "for", name]
    for index in range(len(code)):
        if code[index : index + 4] == head:
            body = " ".join(code[index : end(code, index + 4)])
            arms = re.findall(r"Self :: (\w+) = > \( (\d+) , \)", body)
            return {variant: int(value) for variant, value in arms}
    return {}


def iterators(code: list[str]) -> Iterator[tuple[str, str, list[str]]]:
    """Yield (struct, function, methods) for each iterator that pnet's macro makes."""
    start = code.index("{", code.index("macro_rules"))
    stop = end(code, start)
    triples = zip(code[start:], code[start + 1 : stop], code[start + 2 :], strict=False)
    methods = [name for *words, name in triples if words == ["pub", "fn"]]
    methods.remove("$")  # the function that makes the iterator
    for index in range(stop, len(code)):
        if code[index : index + 2] == ["transport_channel_iterator", "!"]:
            _, struct, function = members(code[index + 3 : end(code, index + 2) - 1])
            yield struct, function, methods


def number(body: list[str]) -> int:
    values = [t for t in body[body.index("=") :] if t[0].isdigit()]
    if len(values) != 1:
        raise ValueError(f"not a plain constant: {' '.join(body)}")
    return int(re.sub(r"(?<=\d)u(8|16|32)$", "", values[0]), 0)


def extract() -> dict[str, Any]:
    crates = sources()
    version, packet_source = crates["pnet_packet"]
    packets: dict[str, list[str]] = {}
    aliases: dict[str, str] = {}
    constants: dict[str, dict[str, int | None]] = {}
    checksums: list[str] = []
    for file in sorted(packet_source.glob("*.rs")):
        path = "" if file.stem == "lib" else file.stem
        code = tokens(file)
        for kind, name, attributes, body in items(code, path):
            parent, _, short = name.rpartition("::")
            if "packet]" in attributes or "(Packet)" in attributes:
                packets[name] = members(body)
            elif kind == "const":
                constants.setdefault(parent, {})[short] = number(body)
            elif kind == "enum":
                values = variants(code, short)
                constants[name] = {v: values.get(v) for v in members(body)}
            elif kind == "fn" and "checksum" in short:
                checksums.append(name)
            elif kind == "type" and "<" not in body:
                aliases[name] = body[body.index("=") + 1]

    channels: dict[str, list[str]] = {}
    for crate in ("datalink", "transport"):
        for kind, name, _, body in items(
            tokens(crates[f"pnet_{crate}"][1] / "lib.rs"), crate
        ):
            if kind in ("struct", "enum"):
                channels[name] = list(dict.fromkeys(members(body)))
            elif kind == "trait":
                methods = [name for fn, name in pairwise(body) if fn == "fn"]
                channels[name] = [f"{method}()" for method in methods]
            elif kind == "fn":
                parent, _, short = name.rpartition("::")
                channels.setdefault(parent, []).append(f"{short}()")
    for struct, function, methods in iterators(
        tokens(crates["pnet_transport"][1] / "lib.rs")
    ):
        channels[f"transport::{struct}"] = [f"{method}()" for method in methods]
        channels["transport"].append(f"{function}()")
    return {
        "version": version,
        "packets": packets,
        "aliases": aliases,
        "constants": constants,
        "checksums": checksums,
        "channels": channels,
    }


if __name__ == "__main__":
    INVENTORY.write_text(json.dumps(extract(), indent=1) + "\n")
