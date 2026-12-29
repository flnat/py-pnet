"""Run the code in the README and the docs, so that it can't go out of date."""

import gzip
import re
import runpy
import subprocess
import sys
from ipaddress import IPv4Address
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import pnet.pcap
from pnet import datalink, packet, transport
from pnet.packet import (
    SLL,
    SLL2,
    UDP,
    Ethernet,
    EtherType,
    ICMPDestinationUnreachable,
    ICMPEchoRequest,
    ICMPTimeExceeded,
    IPProtocol,
    IPv4,
    IPv6,
)
from pnet.pcap import CapturedPacket, LinkType
from tests.captures.files import FILE, NANOSECONDS, Item, pcap, record

ROOT = Path(__file__).parent.parent
EXAMPLES = ROOT / "examples"
# tests/channels/test_examples.py runs docs/channels.md, which needs root.
PAGES = [
    "README.md",
    "docs/index.md",
    "docs/guide.md",
    "docs/recipes.md",
    "docs/captures.md",
]


@pytest.mark.parametrize("page", PAGES)
def test_code_on_page_prints_what_it_says(
    page: str,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The captures that docs/captures.md reads.
    frame = Ethernet(
        source="02:00:00:00:00:01",
        destination="02:00:00:00:00:02",
        ethertype=EtherType.IPV4,
        payload=bytes(46),
    )
    item = Item(1_700_000_000, 123_456_789, bytes(frame), 98)
    capture = pcap([item], magic=NANOSECONDS)
    (tmp_path / "capture.pcap").write_bytes(capture)
    (tmp_path / "capture.pcap.gz").write_bytes(gzip.compress(capture))
    (tmp_path / "cut-off.pcap").write_bytes(capture + record(item)[:-1])
    monkeypatch.chdir(tmp_path)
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
    for module in (packet, datalink, transport, pnet.pcap):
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

    capture.write_bytes(b"something else")
    assert "this is not a .pcap" in run("read_pcap.py", str(capture)).stderr

    capture.write_bytes(FILE[:-1])
    result = run("read_pcap.py", str(capture))
    assert result.stderr == f"{capture}: the file ends inside packet 3\n"
    assert len(result.stdout.splitlines()) == 2


def test_read_pcap_knows_several_link_types(tmp_path: Path) -> None:
    datagram = UDP(source=1000, destination=2000, payload=b"hello")
    ip = IPv4(
        source="192.0.2.1",
        destination="192.0.2.2",
        next_level_protocol=IPProtocol.UDP,
        payload=datagram,
    )
    ip6 = IPv6(
        source="2001:db8::1",
        destination="2001:db8::2",
        next_header=IPProtocol.UDP,
        payload=datagram,
    )
    address = bytes(8)
    line = "192.0.2.1:1000 > 192.0.2.2:2000 UDP 5 bytes\n"
    line6 = "2001:db8::1:1000 > 2001:db8::2:2000 UDP 5 bytes\n"
    cooked = SLL(protocol=EtherType.IPV4, link_layer_address=address, payload=ip)
    cooked2 = SLL2(
        protocol_type=EtherType.IPV6, link_layer_address=address, payload=ip6
    )
    capture = tmp_path / "capture.pcap"
    for link_type, data, expected in (
        (LinkType.LINUX_SLL, cooked, line),
        (LinkType.LINUX_SLL2, cooked2, line6),
        (LinkType.RAW, ip, line),
        (LinkType.RAW, ip6, line6),
        (LinkType.IPV4, ip, line),
        (LinkType.IPV6, ip6, line6),
    ):
        item = Item(0, 0, bytes(data), len(data))
        capture.write_bytes(pcap([item], link_type=link_type))
        result = run("read_pcap.py", str(capture))
        assert result.stdout == expected, result.stderr

    capture.write_bytes(pcap([Item(0, 0, bytes(60), 60)], link_type=127))
    result = run("read_pcap.py", str(capture))
    assert result.stderr == "This script cannot read link type 127\n"


def test_read_pcap_reads_a_file_of_wireshark() -> None:
    result = run("read_pcap.py", str(ROOT / "tests/captures/wireshark.pcapng"))
    assert result.stdout.splitlines() == [
        "192.0.2.1:50000 > 198.51.100.7:9 UDP 5 bytes",
        "Malformed packet: UDP needs at least 8 bytes, got 4",
        "192.0.2.1:50002 > 198.51.100.7:9 UDP 3 bytes",
        "192.0.2.1:50001 > 198.51.100.7:443 TCP SYN",
    ], result.stderr


def test_the_docs_find_the_ip_packet_of_a_tunnel() -> None:
    page = (ROOT / "docs/captures.md").read_text()
    names: dict[str, Any] = {}
    [code] = re.findall(r"```python\n([^`]*def network_packet.*?)```", page, re.DOTALL)
    exec(code, names)
    ip = IPv4(source="192.0.2.1", destination="192.0.2.2", next_level_protocol=1)
    ip6 = IPv6(source="2001:db8::1", destination="2001:db8::2", next_header=1)
    for expected in (ip, ip6):
        for link_type, before in ((0, 4), (108, 4), (101, 0), (228, 0), (229, 0)):
            data = bytes(before) + bytes(expected)
            captured = CapturedPacket(data, time_ns=None, link_type=link_type)
            assert names["network_packet"](captured) == expected
    other = CapturedPacket(b"", time_ns=None, link_type=LinkType.ETHERNET)
    assert names["network_packet"](other) is None


def test_the_docs_name_every_link_type() -> None:
    page = (ROOT / "docs/captures.md").read_text()
    table = page.partition("## Link types")[2].partition("```")[0]
    lines = [line for line in table.splitlines() if line.startswith("| `")]
    rows = [line.split("|") for line in lines if "| Number |" not in line]
    listed = {
        name: int(number)
        for row in rows
        for name, number in zip(
            re.findall(r"`(\w+)`", row[1]), row[2].split(","), strict=True
        )
    }
    assert listed == {member.name: member.value for member in LinkType}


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
