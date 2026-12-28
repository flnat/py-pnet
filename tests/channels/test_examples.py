"""Run the channel guide and the traceroute script, which open real channels."""

import re
import subprocess
import sys
from collections.abc import Iterator

import pytest

from tests.test_docs import ROOT, check_page, run

pytestmark = pytest.mark.privileged


def test_code_in_the_channel_guide_prints_what_it_says(
    capsys: pytest.CaptureFixture[str],
) -> None:
    check_page("docs/channels.md", capsys)


def test_traceroute_reaches_this_computer_at_once() -> None:
    result = run("traceroute.py", "127.0.0.1")
    assert result.stdout == " 1 127.0.0.1\n", result.stderr


def ip(*arguments: str) -> None:
    subprocess.run(["ip", *arguments], check=True)


@pytest.fixture
def router() -> Iterator[None]:
    """Connects this network to the host 10.0.2.2, with a router in between.

    The router knows no way to the network 10.0.3.0/24.
    """
    try:
        for name in ("router", "host"):
            ip("netns", "add", name)
        # Each cable has one end in the network on its left.
        for cable, left, right, there in [
            ("cable1", "10.0.1.2/24", "10.0.1.1/24", "router"),
            ("cable2", "10.0.2.1/24", "10.0.2.2/24", "host"),
        ]:
            here = [] if there == "router" else ["-n", "router"]
            peer = ["peer", "name", cable, "netns", there]
            ip(*here, "link", "add", cable, "type", "veth", *peer)
            for side, address in ((here, left), (["-n", there], right)):
                ip(*side, "address", "add", address, "dev", cable)
                ip(*side, "link", "set", cable, "up")
        for network in ("10.0.2.0/24", "10.0.3.0/24"):
            ip("route", "add", network, "via", "10.0.1.1")
        ip("-n", "router", "route", "add", "unreachable", "10.0.3.0/24")
        ip("-n", "host", "route", "add", "default", "via", "10.0.2.1")
        forward = ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"]
        ip("netns", "exec", "router", *forward)
        yield
    finally:
        # Linux removes a deleted network later, and its cables with it. The next
        # test could then not create this one again.
        subprocess.run(["ip", "link", "delete", "cable1"], check=False)
        for name in ("router", "host"):
            subprocess.run(["ip", "netns", "delete", name], check=False)


@pytest.mark.skipif(sys.platform != "linux", reason="needs networks of its own")
@pytest.mark.usefixtures("router")
def test_traceroute_shows_the_router_and_the_host_as_in_the_docs() -> None:
    page = (ROOT / "docs/examples.md").read_text()
    command = re.escape('$ sudo "$(command -v python)" traceroute.py ')
    shown = re.search(command + r"(\S+)\n(.*?)```", page, re.DOTALL)
    assert shown
    result = run("traceroute.py", shown[1])
    assert result.stdout == shown[2], result.stderr


@pytest.mark.skipif(sys.platform != "linux", reason="needs networks of its own")
@pytest.mark.usefixtures("router")
def test_traceroute_marks_a_router_that_knows_no_way_to_the_host() -> None:
    result = run("traceroute.py", "10.0.3.3")
    assert result.stdout == " 1 10.0.1.1 unreachable, code 1\n", result.stderr
