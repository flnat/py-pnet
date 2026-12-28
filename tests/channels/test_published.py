"""Not for `main`: runs two examples of the docs with the package from PyPI."""

import re
import subprocess
import sys
from pathlib import Path

import pytest

from tests.channels.test_datalink import example
from tests.test_docs import ROOT

VERSION = "0.2.0a4"
FOLDER = Path("/tmp/published")
PYTHON = FOLDER / "bin/python"
CHECK = f"""
import importlib.metadata
import platform
import sys
from pathlib import Path

import pnet._core

version = importlib.metadata.version("py-pnet")
library = Path(pnet._core.__file__).resolve()
# On macOS, /tmp is a link to /private/tmp.
print(version, library.is_relative_to(Path("{FOLDER}").resolve()))
print("Python", platform.python_version(), "on", sys.platform, file=sys.stderr)
print(sys.prefix, pnet._core.__file__, library, file=sys.stderr)
"""


def ping() -> str:
    page = (ROOT / "docs/channels.md").read_text()
    blocks: list[str] = re.findall(r"```python\n(.*?)```", page, re.DOTALL)
    return blocks[0]


def test_the_release_installs() -> None:
    """Runs as a normal user, before the tests as root, which may have no internet."""
    python = f"{sys.version_info.major}.{sys.version_info.minor}"
    # Without --python, uv would take the environment of the project.
    install = ["uv", "pip", "install", "--python", str(PYTHON), "--refresh"]
    for command in (
        ["uv", "venv", "--no-config", "--python", python, str(FOLDER)],
        [*install, "--no-config", "--only-binary", ":all:", f"py-pnet=={VERSION}"],
    ):
        subprocess.run(command, check=True, timeout=120)


@pytest.mark.privileged
@pytest.mark.parametrize(
    ("code", "expected"),
    [(example("send"), "captured"), (ping(), "127.0.0.1 1 b'hello'")],
    ids=["capture", "ping"],
)
def test_an_example_runs_with_the_release(
    code: str, expected: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    command = [str(PYTHON), "-c", CHECK + code]
    result = subprocess.run(
        command, cwd=tmp_path, capture_output=True, text=True, timeout=60
    )
    with capsys.disabled():
        print(f"\npublished: {result.returncode} {result.stdout!r} {result.stderr!r}")
    assert result.stdout == f"{VERSION} True\n{expected}\n"
    assert result.returncode == 0
