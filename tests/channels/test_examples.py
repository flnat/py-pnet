"""Run the channel guide and the traceroute script, which open real channels."""

import re
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

import pnet
from tests.test_docs import ROOT, check_page, run

pytestmark = pytest.mark.privileged


def test_code_in_the_channel_guide_prints_what_it_says(
    capsys: pytest.CaptureFixture[str],
) -> None:
    check_page("docs/channels.md", capsys)


def command(start: str) -> str:
    """The command in the channel guide that starts this way, for root."""
    page = (ROOT / "docs/channels.md").read_text()
    lines: list[str] = re.findall(r"```sh\nsudo (.*)\n```", page)
    (found,) = [line for line in lines if line.startswith(start)]
    return found


OPENS_CHANNELS = """
import os
import re

from pnet import datalink, transport

with datalink.open_channel("lo"), transport.open_channel(1):
    with open("/proc/self/status") as status:
        print(os.getuid(), re.search("CapEff:\\s*(.*)", status.read())[1])
"""


@pytest.mark.skipif(sys.platform != "linux", reason="macOS has no capabilities")
def test_the_commands_in_the_guide_give_only_the_right_to_open_channels() -> None:
    owner = ROOT.stat()
    user, group = owner.st_uid, owner.st_gid
    only_net_raw = f"{user} {1 << 13:016x}\n"
    # A normal user can't enter the folders of pytest.
    with tempfile.TemporaryDirectory() as folder:
        Path(folder).chmod(0o755)
        environment = [sys.executable, "-m", "venv", "--copies", "--without-pip"]
        subprocess.run([*environment, ".venv"], cwd=folder, check=True)
        (packages,) = Path(folder).glob(".venv/lib/python3*/site-packages")
        (packages / "pnet.pth").write_text(str(Path(pnet.__file__).parents[1]))
        (Path(folder) / "script.py").write_text(OPENS_CHANNELS)

        once = command("setpriv")
        for number, name in ((user, "-u"), (group, "-g")):
            once = once.replace(f"$(id {name})", str(number))
        started = subprocess.run(
            once, shell=True, cwd=folder, capture_output=True, text=True
        )
        assert started.stdout == only_net_raw, started.stderr

        def start() -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [".venv/bin/python", "script.py"],
                user=user,
                group=group,
                extra_groups=[],
                cwd=folder,
                capture_output=True,
                text=True,
            )

        always = command("setcap")
        subprocess.run(always, shell=True, cwd=folder, check=True)
        started = start()
        assert started.stdout == only_net_raw, started.stderr

        undo = always.replace("cap_net_raw+ep", "-r")
        subprocess.run(undo, shell=True, cwd=folder, check=True)
        assert "needs the capability CAP_NET_RAW" in start().stderr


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
