"""How much memory reading takes, measured in a process of its own."""

import subprocess
import sys

import pytest

# The file is made while it is read. It stops the test as soon as the process grows
# too much, because macOS has no limit for the memory of a process.
SCRIPT = """
import resource, struct, sys
from pathlib import Path
from pnet.packet import PacketError
from pnet.pcap import PcapReader

MIB = 2**20

def status(name):
    lines = Path("/proc/self/status").read_text().splitlines()
    return next(int(line.split()[1]) * 1024 for line in lines if line.startswith(name))

def peak():
    if sys.platform == "linux":
        return status("VmHWM:")
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

before = peak()
if sys.platform == "linux":
    limit = status("VmSize:") + 64 * MIB
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))

def check():
    assert peak() - before < 16 * MIB, f"grew by {(peak() - before) / MIB:.0f} MiB"

HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 0, 1)
"""

STREAM = """
RECORD = struct.pack("<4I", 7, 0, 60_001, 60_001) + bytes(60_001)
COUNT = 2 * 1024 * MIB // len(RECORD) + 1

class Stream:
    def __init__(self):
        self.start, self.position, self.calls = HEADER, 0, 0
        self.twice, self.left = RECORD * 3, COUNT * len(RECORD)
    def read(self, size):
        if self.start:
            start, self.start = self.start, b""
            return start
        self.calls += 1
        if self.calls % 100 == 0:
            check()
        size = min(size, self.left)
        chunk = self.twice[self.position : self.position + size]
        self.position = (self.position + size) % len(RECORD)
        self.left -= size
        return chunk

assert sum(packet.time_ns == 7 * 10**9 for packet in PcapReader(Stream())) == COUNT
check()
"""

CLAIMS = """
import io
for size, error in ((128 * MIB, EOFError), (128 * MIB + 1, PacketError),
                    (2**32 - 1, PacketError)):
    data = HEADER + struct.pack("<4I", 7, 0, size, size) + bytes(100)
    try:
        next(PcapReader(io.BytesIO(data)))
    except error:
        pass
    else:
        sys.exit(f"no {error.__name__} for {size}")
check()
"""


@pytest.mark.parametrize("script", [STREAM, CLAIMS], ids=["2 GiB", "claims"])
def test_memory_stays_small(script: str) -> None:
    result = subprocess.run(
        [sys.executable, "-c", SCRIPT + script],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
