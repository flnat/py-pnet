"""Run the code in the README and the docs, so that it can't go out of date."""

import re
import runpy
import subprocess
import sys
from ipaddress import IPv4Address
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pnet import datalink, packet, transport
from pnet.packet import (
    UDP,
    ICMPDestinationUnreachable,
    ICMPEchoRequest,
    ICMPTimeExceeded,
    IPProtocol,
    IPv4,
)

ROOT = Path(__file__).parent.parent
EXAMPLES = ROOT / "examples"
# tests/channels/test_examples.py runs docs/channels.md, which needs root.
PAGES = ["README.md", "docs/index.md", "docs/guide.md", "docs/recipes.md"]


@pytest.mark.parametrize("page", PAGES)
def test_code_on_page_prints_what_it_says(
    page: str, capsys: pytest.CaptureFixture[str]
) -> None:
    check_page(page, capsys)


def check_page(page: str, capsys: pytest.CaptureFixture[str]) -> None:
    """Every `print` has its output in a comment on the same line."""
    blocks = re.findall(r"```python\n(.*?)```", (ROOT / page).read_text(), re.DOTALL)
    code = "\n".join(blocks)
    prints = re.findall(r"^ *print\(.*$", code, re.MULTILINE)
    expected = [line.partition(")  # ")[2] for line in prints]
    names: dict[str, Any] = {}
    for block in blocks:
        exec(block, names)

    assert expected and all(expected)
    assert capsys.readouterr().out.splitlines() == expected


def test_the_types_of_all_code_are_right(tmp_path: Path) -> None:
    pytest.importorskip("mypy")
    for page in (*PAGES, "docs/channels.md"):
        code = re.findall(
            r"```(python|py)\n(.*?)```", (ROOT / page).read_text(), re.DOTALL
        )
        name = page.removesuffix(".md").replace("/", "_")
        # The examples of one page build on each other, except for those marked `py`.
        together = "\n".join(block for kind, block in code if kind == "python")
        alone = [block for kind, block in code if kind == "py"]
        for number, block in enumerate([together, *alone]):
            (tmp_path / f"{name}_{number}.py").write_text(block)
    # Examples may leave out the types of their own functions, and use a name again.
    # Some work only on Linux.
    options = ["--strict", "--allow-untyped-defs", "--allow-untyped-calls"]
    options += ["--allow-redefinition", "--platform=linux", "--cache-dir=.cache"]
    result = subprocess.run(
        [sys.executable, "-m", "mypy", *options, "."],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_field_names_in_the_reference_exist() -> None:
    page = (ROOT / "docs/reference.md").read_text()
    table = page.partition("## Field names")[2].partition("## Link layer")[0]
    names = re.findall(r"`(\w+)\.(\w+)`", table)
    assert names
    for kind, field in names:
        assert hasattr(getattr(packet, kind), field), f"{kind}.{field}"


def test_reference_lists_every_public_name() -> None:
    page = (ROOT / "docs/reference.md").read_text()
    for module in (packet, datalink, transport):
        listed = re.findall(rf"^::: {module.__name__}\.(\w+)$", page, re.MULTILINE)
        assert sorted(listed) == sorted(module.__all__)


def run(script: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, EXAMPLES / script, *arguments],
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_capture_scripts_print_what_the_docs_show(tmp_path: Path) -> None:
    capture = str(tmp_path / "demo.pcap")
    written = run("write_pcap.py", capture)
    read = run("read_pcap.py", capture)

    page = (ROOT / "docs/examples.md").read_text()
    shown = re.search(r"\$ python read_pcap\.py demo\.pcap\n(.*?)```", page, re.DOTALL)
    assert written.stdout == f"Wrote 2 packets to {capture}\n", written.stderr
    assert shown and read.stdout == shown[1], read.stderr


def test_read_pcap_reports_what_it_cannot_read(tmp_path: Path) -> None:
    capture = tmp_path / "demo.pcap"
    run("write_pcap.py", str(capture))
    capture.write_bytes(capture.read_bytes() + bytes(8) + b"\3\0\0\0" * 2 + b"abc")
    assert run("read_pcap.py", str(capture)).stdout.endswith(
        "Malformed packet: Ethernet needs at least 14 bytes, got 3\n"
    )

    capture.write_bytes(b"\x0a\x0d\x0d\x0a" + bytes(40))
    assert "Not a pcap file" in run("read_pcap.py", str(capture)).stderr


@pytest.mark.skipif(sys.platform != "linux", reason="macOS can block loopback pings")
def test_ping_script_gets_answers() -> None:
    result = run("ping.py", "127.0.0.1")
    if "PermissionError" in result.stderr:
        pytest.skip("this system does not allow ping sockets")
    assert result.stdout.count("127.0.0.1 answered") == 3, result.stderr


HOST = IPv4Address("192.0.2.9")


def probe(
    host: IPv4Address = HOST,
    source: int = 50000,
    destination: int = 7,
    protocol: int = IPProtocol.UDP,
) -> IPv4:
    return IPv4(
        source="192.0.2.1",
        destination=host,
        next_level_protocol=protocol,
        payload=UDP(source=source, destination=destination),
    )


def test_traceroute_skips_packets_that_are_malformed_or_for_other_programs() -> None:
    answer = runpy.run_path(str(EXAMPLES / "traceroute.py"))["answer"]
    others = [
        b"",
        b"\x03",
        b"\x0b" + bytes(6),
        bytes(ICMPEchoRequest(identifier=7)),
        bytes(ICMPTimeExceeded(payload=bytes(probe())[:19])),
        bytes(ICMPTimeExceeded(payload=bytes(probe())[:27])),
        bytes(ICMPTimeExceeded(payload=probe(host=HOST + 1))),
        bytes(ICMPTimeExceeded(payload=probe(source=50001))),
        bytes(ICMPTimeExceeded(payload=probe(destination=8))),
        bytes(ICMPDestinationUnreachable(payload=probe(protocol=IPProtocol.TCP))),
    ]
    for ours, code in [
        (bytes(ICMPTimeExceeded(payload=probe())), None),
        (bytes(ICMPDestinationUnreachable(icmp_code=1, payload=probe())), 1),
        (bytes(ICMPDestinationUnreachable(icmp_code=3, payload=probe())), 3),
    ]:
        arriving = [(data, "192.0.2.5") for data in (*others, ours)]
        icmp = SimpleNamespace(receive=lambda _, arriving=arriving: arriving.pop(0))
        assert answer(icmp, (HOST, 50000, 7), timeout=5) == ("192.0.2.5", code)
        assert not arriving


def test_traceroute_stops_waiting_while_other_packets_arrive() -> None:
    answer = runpy.run_path(str(EXAMPLES / "traceroute.py"))["answer"]
    icmp = SimpleNamespace(receive=lambda _: (b"", "192.0.2.5"))
    with pytest.raises(TimeoutError):
        answer(icmp, (HOST, 50000, 7), timeout=0.1)
