"""Run the code in the README and the docs, so that it can't go out of date."""

import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pnet import datalink, packet, transport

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
