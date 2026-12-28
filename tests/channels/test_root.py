"""The tests that need root must not touch a computer that is in use."""

import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from tests.channels.root import refusal

ROOT = Path(__file__).parent.parent.parent
ON_GITHUB = {"GITHUB_ACTIONS": "true"}


@pytest.mark.parametrize(
    ("system", "user", "interfaces", "environment", "reason"),
    [
        ("linux", 0, ["lo", "eth0"], ON_GITHUB, "found the network interface eth0"),
        ("linux", 0, ["docker0", "lo"], {}, "found the network interface docker0"),
        ("linux", 1000, ["lo"], ON_GITHUB, "they need root"),
        ("darwin", 0, ["lo0", "en0"], {}, "on darwin they only run on GitHub"),
        ("darwin", 0, ["lo0"], {"GITHUB_ACTIONS": ""}, "on darwin they only run"),
        ("darwin", 501, ["lo0"], ON_GITHUB, "they need root"),
    ],
)
def test_refuses_a_computer_that_is_in_use(
    system: str,
    user: int,
    interfaces: list[str],
    environment: dict[str, str],
    reason: str,
) -> None:
    assert (refusal(system, user, interfaces, environment) or "").startswith(reason)


def test_accepts_a_network_of_its_own_and_the_machines_of_github() -> None:
    assert refusal("linux", 0, ["lo"], {}) is None
    assert refusal("darwin", 0, ["lo0", "en0"], ON_GITHUB) is None


@pytest.mark.skipif(os.geteuid() == 0, reason="must not start them as root")
def test_the_refusal_comes_before_the_first_test(tmp_path: Path) -> None:
    """Runs a test that would leave a file, on this computer and as this user."""
    trace = tmp_path / "trace"
    folder = tmp_path / "tests" / "channels"
    folder.mkdir(parents=True)
    for package in (folder.parent, folder):
        (package / "__init__.py").touch()
    for name in ("conftest.py", "root.py"):
        (folder / name).write_text((ROOT / "tests/channels" / name).read_text())
    (folder / "test_trace.py").write_text(
        "from pathlib import Path\n"
        "import pytest\n"
        "@pytest.fixture(autouse=True, scope='session')\n"
        "def trace():\n"
        f"    Path({str(trace)!r}).touch()\n"
        "@pytest.mark.privileged\n"
        "def test_privileged(): pass\n"
        "def test_normal(): pass\n"
    )
    (tmp_path / "pytest.ini").write_text("[pytest]\nmarkers = privileged\n")

    def run(marker: str) -> subprocess.CompletedProcess[str]:
        command = [sys.executable, "-m", "pytest", "-p", "no:cacheprovider"]
        return subprocess.run(
            [*command, "-m", marker, "tests/channels"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=60,
        )

    refused = run("privileged")
    assert refused.returncode == 1, refused.stdout
    assert "The privileged tests refuse to run: " in refused.stdout + refused.stderr
    assert not trace.exists()

    normal = run("not privileged")
    assert "1 passed, 1 deselected" in normal.stdout
    assert trace.exists()


@pytest.mark.privileged
def test_the_privileged_tests_have_root_and_a_working_loopback() -> None:
    # Protocol 253 is reserved for experiments.
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, 253) as raw:
        raw.settimeout(5)
        raw.sendto(b"hello", ("127.0.0.1", 0))
        assert raw.recv(100).endswith(b"hello")
