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

# Blocks of 1 GiB: the options of an interface and of a packet, and an unknown one.
BLOCKS = """
import io

MANY = 2**30 // 2**16
SECTION = struct.pack("<3I2HqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
INTERFACE = struct.pack("<2I2H2I", 1, 20, 1, 0, 0, 20)
OPTION = struct.pack("<2H", 2, 2**16 - 4) + bytes(2**16 - 4)
RESOLUTION = struct.pack("<2H4B", 9, 1, 9, 0, 0, 0)

def packet(size):
    return struct.pack("<5I", 0, 0, 7, size, size)

def block(kind, start, chunk=b"", count=0, end=b""):
    length = 12 + len(start) + len(chunk) * count + len(end)
    yield struct.pack("<2I", kind, length) + start
    for _ in range(count):
        yield chunk
    yield end + struct.pack("<I", length)

class Stream:
    def __init__(self, *blocks):
        self.chunks = (chunk for block in blocks for chunk in block)
        self.rest, self.calls = b"", 0
    def read(self, size):
        self.calls += 1
        if self.calls % 100 == 0:
            check()
        chunk = self.rest or next(self.chunks, b"")
        self.rest = chunk[size:]
        return chunk[:size]

stream = Stream(
    [SECTION],
    block(1, struct.pack("<2HI", 1, 0, 0), OPTION, MANY, RESOLUTION),
    block(6, packet(4) + b"some", OPTION, MANY),
    block(0x80000001, b"", bytes(2**16), MANY),
    block(6, packet(4) + b"more"),
)
packets = [(bytes(packet), packet.time_ns) for packet in PcapReader(stream)]
assert packets == [(b"some", 7), (b"more", 7)]
check()

for size, error in ((128 * MIB, EOFError), (128 * MIB + 1, PacketError),
                    (2**32 - 1, PacketError)):
    long = struct.pack("<2I", 6, 2**32 - 4) + packet(size)
    simple = struct.pack("<3I", 3, 2**32 - 4, size)
    for start in long, simple:
        try:
            next(PcapReader(io.BytesIO(SECTION + INTERFACE + start + bytes(100))))
        except error:
            pass
        else:
            sys.exit(f"no {error.__name__} for {size}")
check()
"""


@pytest.mark.parametrize(
    "script", [STREAM, CLAIMS, BLOCKS], ids=["2 GiB", "claims", "blocks of 1 GiB"]
)
def test_memory_stays_small(script: str) -> None:
    result = subprocess.run(
        [sys.executable, "-c", SCRIPT + script],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
