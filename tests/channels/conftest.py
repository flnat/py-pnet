import os
import socket
import subprocess
import sys

import pytest

from tests.channels.root import refusal


def pytest_collection_finish(session: pytest.Session) -> None:
    """Checks the computer before the first test or fixture runs."""
    if not any(item.get_closest_marker("privileged") for item in session.items):
        return
    interfaces = [name for _, name in socket.if_nameindex()]
    problem = refusal(sys.platform, os.geteuid(), interfaces, os.environ)
    if problem:
        pytest.exit(f"The privileged tests refuse to run: {problem}", returncode=1)
    if sys.platform == "linux":
        # A new network starts with its loopback interface switched off.
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
