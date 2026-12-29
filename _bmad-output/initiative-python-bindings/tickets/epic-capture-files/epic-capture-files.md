---
type: epic
title: "Read and write capture files"
parent: initiative-python-bindings
covers: ["CAP-5", "E06"]
okrs: []
invariants: ["INV-1", "INV-4", "INV-6", "INV-7"]
sources: [_bmad-output/initiative-python-bindings/initiative-python-bindings.md, _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md]
companions: [_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md]
after: [epic-release]
refined: true
risk: medium
---

# Read and write capture files

## Description

Reads the `.pcap` and `.pcapng` files that tcpdump and Wireshark write, and saves packets to `.pcap` files that they open. Until now, each script had to take the file format apart by itself, as the two examples in the repository do. This is the only new feature of version 1.1.

## Outcome

A developer loops over the packets of a capture file, and saves what a channel receives, without knowing the file format.

## OKRs

None. The OKRs measure parity with pnet, installation and the speed of parsing, and capture files go beyond what pnet does. E06-REQ-15 holds the speed of reading, and `Done when` holds the rest.

## Invariants

- **INV-1 — No panics:** IF input bytes, field values or payload sizes are invalid, THEN py-pnet shall raise a documented Python exception.
- **INV-4 — Memory safety:** py-pnet shall keep every packet object valid after its channel receives another packet or closes.
- **INV-6 — Typed API:** py-pnet shall ship a type stub for every public name.
- **INV-7 — Unprivileged packets:** py-pnet shall parse and build packets without elevated privileges.

For this epic, INV-4 means that a captured packet stays valid after the reader goes on or closes, and INV-7 that no file needs root.

## Requirements

- **E06-REQ-01 — Read:** WHEN a developer opens a `.pcap` file by its path or as an open binary file, `PcapReader` shall yield every packet in the order of the file.
- **E06-REQ-02 — What a packet has:** Each `CapturedPacket` shall be the captured bytes, as a subclass of `bytes`, with the time in `time_ns`, the link type in `link_type` and the size on the network in `original_length`.
- **E06-REQ-03 — Exact time:** `time_ns` shall be the whole number of nanoseconds since 1970 in UTC, without a step through floats.
- **E06-REQ-04 — Variants:** `PcapReader` shall read files in both byte orders, with times in microseconds and in nanoseconds.
- **E06-REQ-05 — Copies:** A copy and a pickle of a captured packet shall have the same bytes, time, link type and original size.
- **E06-REQ-06 — Little memory:** WHILE it reads a file of any size, `PcapReader` shall keep at most its read buffer, one packet and the interfaces of one section in memory.
- **E06-REQ-07 — Huge length:** IF the file states more than 128 MiB for one packet, THEN `PcapReader` shall raise a `PacketError` without reserving memory for it.
- **E06-REQ-08 — Cut off:** IF the file ends inside a packet, a block or its header, THEN `PcapReader` shall yield every packet before that and raise `EOFError`.
- **E06-REQ-09 — Not a capture:** IF the bytes are neither a `.pcap` file of version 2.4 nor a `.pcapng` file, THEN opening it shall raise a `PacketError` that says what was found.
- **E06-REQ-10 — Streams:** WHEN the bytes of a packet have arrived through a pipe, `PcapReader` shall yield the packet without waiting for more.
- **E06-REQ-11 — Closing:** `close` and the end of a `with` block shall close the file only if py-pnet opened it.
- **E06-REQ-12 — Closed:** IF a developer reads from a closed reader or writes to a closed writer, THEN it shall raise a `ValueError`.
- **E06-REQ-13 — Errors of the file:** IF the file raises an error, THEN `PcapReader` and `PcapWriter` shall pass it on unchanged. Only a `StopIteration` shall become a `RuntimeError` with the original as its cause, because a loop would take it for the end. The reader can go on after an error. IF the file returns something other than bytes, or more than the reader asked for, THEN the reader shall raise an error and be at its end, because bytes are missing. After an error of the file, the writer shall raise a `ValueError` from `write` and `flush`, and `close` shall write nothing more, because the file can end in the middle of a packet.
- **E06-REQ-14 — Which class:** The documentation shall name the packet class for each link type that has one, and show what to do for the others.
- **E06-REQ-15 — Speed:** The benchmark shall read a `.pcap` file at least 1.5× as fast as scapy's `RawPcapReader` on the same machine.
- **E06-REQ-16 — Short example for reading:** `examples/read_pcap.py` shall read Ethernet, cooked and raw IP captures without code for the file format.
- **E06-REQ-17 — Write:** WHEN a developer passes bytes or a packet to `write`, `PcapWriter` shall add it to the file with the current time.
- **E06-REQ-18 — Given values:** WHEN a developer passes `time_ns` or `original_length`, the file shall hold exactly this value.
- **E06-REQ-19 — Copy from a file:** WHEN a developer passes a `CapturedPacket` to `write`, the file shall hold its time and its original length, also one below the captured size.
- **E06-REQ-20 — Link type of a file:** `PcapWriter` shall take the link type from its argument. Without one, the first `CapturedPacket` decides, and anything else means Ethernet. IF a later `CapturedPacket` has another link type, THEN `write` shall raise a `ValueError`.
- **E06-REQ-21 — Impossible values:** IF the format or libpcap can't hold a time, a size or a link type, or the caller passes an `original_length` below the size of the packet, THEN `write`, `PcapWriter` and `CapturedPacket` shall raise a `ValueError` and leave the file as it is.
- **E06-REQ-22 — Other programs:** tcpdump and scapy shall read the same bytes, times and sizes from the file that `PcapWriter` got. libpcap shall read a packet above 262,144 bytes whole, if its link type allows this size.
- **E06-REQ-23 — No mixed files:** IF an open file is not at its start, or a path ends in `.pcapng`, THEN `PcapWriter` shall raise a `ValueError` and write nothing. A file without a position, such as a pipe, counts as being at its start.
- **E06-REQ-24 — Flush:** WHEN a developer calls `flush`, other programs shall be able to read every packet written so far.
- **E06-REQ-25 — Threads:** WHILE several threads write to one `PcapWriter` that got a path, the file shall hold each packet in one piece. The thread that has waited longest shall be next, also if it calls `close`, and also if another one writes without a pause. While a thread runs its signal handlers, others may pass it, and it keeps its place.
- **E06-REQ-26 — Save a capture:** The documentation shall show how to save what a channel receives, in at most 5 lines after the imports.
- **E06-REQ-27 — Short example for writing:** `examples/write_pcap.py` shall write its file without code for the file format.
- **E06-REQ-28 — Read .pcapng:** WHEN a developer opens a `.pcapng` file, `PcapReader` shall yield the packets of its enhanced, simple and old packet blocks, each with the link type of its interface.
- **E06-REQ-29 — Times of an interface:** `PcapReader` shall apply the resolution and the offset that an interface states, and leave out parts of a nanosecond.
- **E06-REQ-30 — No time:** IF a packet has no time in the file, THEN `time_ns` shall be `None`.
- **E06-REQ-31 — Sections:** WHEN a new section starts, `PcapReader` shall use its byte order and only its interfaces.
- **E06-REQ-32 — Other blocks:** `PcapReader` shall skip every other block, also one of an unknown type, without keeping it in memory.
- **E06-REQ-33 — Broken blocks:** IF the lengths of a block or of an option about time can't be right, an interface states its resolution or its offset twice, or a packet names an interface that the section doesn't have, THEN `PcapReader` shall raise a `PacketError`.
- **E06-REQ-34 — Empty captures:** WHEN a developer passes a link type, `PcapWriter` shall write the file header at once, otherwise with the first packet, `flush` or `close`. So a capture without packets is a valid file.
- **E06-REQ-35 — Other versions:** `PcapReader` shall read sections of version 1.0 and 1.2, and skip a section of another version up to the next one. IF it could read no section, THEN it shall raise a `PacketError` at the end of the file. IF a skipped section is cut off, THEN it shall raise `EOFError`.
- **E06-REQ-36 — Reserved bits:** `PcapReader` shall take the link type of a `.pcap` file from the lower 16 bits of its field. IF one of the reserved bits above them is set, THEN it shall raise a `PacketError`.
- **E06-REQ-37 — Calls from inside:** IF the same thread calls a writer again while it writes, for example in a signal handler, THEN the writer shall raise a `RuntimeError`, as Python's own files do.

## API

These names and arguments stay for years, so they are part of the plan:

```python
class CapturedPacket(bytes):
    def __new__(cls, data, /, *, time_ns: int | None, link_type: int, original_length: int | None = None)
    time_ns: int | None
    link_type: int
    original_length: int  # len(data) if nothing else is passed

class PcapReader:  # iterable once
    def __new__(cls, file, /)
    closed: bool
    def close(self) -> None

class PcapWriter:
    def __new__(cls, file, /, *, link_type: int | None = None)
    link_type: int | None  # None until something decides it
    closed: bool
    def write(self, packet, /, *, time_ns: int | None = None, original_length: int | None = None) -> None
    def flush(self) -> None
    def close(self) -> None
```

- The reader and the writer also work in a `with` block. `file` is a path or an open binary file.
- `CapturedPacket` takes only keywords after the bytes. So comments or the name of an interface can follow later.
- A captured packet that a developer creates has to state its link type and its time, even if that is `None`. A wrong guess would end up in a file.
- `link_type` is 0 to 65,535, and `original_length` is from the size of the packet up to 32 bits. Anything else is a `ValueError`. Only a reader and a pickle create packets whose original size is below the captured one.
- The bytes of a `CapturedPacket` are a buffer or a packet. A number is a `TypeError`, because `bytes(5)` would mean 5 zero bytes.
- In `write`, `time_ns=None` means the time of a `CapturedPacket`, and the current time for everything else.

## Story Coverage Matrix

| Story | Chunky Vertical Slice | Requirements Covered | Binding Invariants | OKRs Moved | After |
|---|---|---|---|---|---|
| **S1** | Developers read a .pcap file | E06-REQ-01, E06-REQ-02, E06-REQ-03, E06-REQ-04, E06-REQ-05, E06-REQ-06, E06-REQ-07, E06-REQ-08, E06-REQ-09, E06-REQ-10, E06-REQ-11, E06-REQ-12, E06-REQ-13, E06-REQ-14, E06-REQ-15, E06-REQ-16, E06-REQ-36 | INV-1, INV-4, INV-6, INV-7 | — | — |
| **S2** | Developers save packets to a .pcap file | E06-REQ-11, E06-REQ-12, E06-REQ-13, E06-REQ-17, E06-REQ-18, E06-REQ-19, E06-REQ-20, E06-REQ-21, E06-REQ-22, E06-REQ-23, E06-REQ-24, E06-REQ-25, E06-REQ-26, E06-REQ-27, E06-REQ-34, E06-REQ-37 | INV-1, INV-6, INV-7 | — | S1 |
| **S3** | Developers read a .pcapng file | E06-REQ-06, E06-REQ-07, E06-REQ-08, E06-REQ-10, E06-REQ-28, E06-REQ-29, E06-REQ-30, E06-REQ-31, E06-REQ-32, E06-REQ-33, E06-REQ-35 | INV-1, INV-4, INV-6, INV-7 | — | S1 |

S1 comes first, because it creates the module, the captured packet and the link types. S2 and S3 can then run at the same time. The story that is merged last leaves nothing for a release story: merging the release pull request publishes 1.1.

## Done when

- A loop over a file from tcpdump and over one from Wireshark gives the same bytes, times and sizes as scapy reads from them. The stories name where scapy itself is wrong.
- tcpdump opens a file that a channel was saved to, and prints its packets.
- Both example scripts contain no code for the file format.
- Random and damaged files end in a documented error, without a crash and without more memory than E06-REQ-06 and E06-REQ-07 allow (INV-1).

## Boundaries

- Non-goal: choosing a packet class for the bytes. The developer parses them, as with channels.
- Non-goal: comments, names, statistics and keys in `.pcapng` files. The reader skips them.
- Non-goal: other formats, such as snoop, ERF or the variants of `.pcap` that no libpcap writes, and compressed files. `gzip.open` gives a file that the reader accepts.
- Later: writing `.pcapng`, adding packets to an existing file, and channels that return packets with the time at which the system received them.
- Touch point: `pnet.datalink` and `pnet.transport` — their bytes go into a writer unchanged; owner: epic-datalink and epic-transport.

## References

- parent — _bmad-output/initiative-python-bindings/initiative-python-bindings.md, section Capabilities
- prd — _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md, section Epic map
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-18 to AD-20) and Consistency conventions
- format — https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-09.txt
- format — https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-06.txt
- link types — https://www.tcpdump.org/linktypes.html

## Notes

- Decision: 2026-12-29 — The maintainer wants capture files in 1.1. Work starts before 1.0.0 is out, but nothing is merged before that.
- Decision: 2026-12-29 — The maintainer agreed to the names `pnet.pcap`, `PcapReader`, `PcapWriter`, `CapturedPacket` and `LinkType`. People search for "pcap", and scapy has a `PcapReader` and a `PcapWriter` too. `pnet.capture` was the alternative, but "capture" already means live traffic in the documentation of `pnet.datalink`.
- Decision: 2026-12-29 — The maintainer agreed that 1.1 leaves out writing `.pcapng` and adding to an existing file, for the reasons in AD-20. Both can come later without a breaking change.
- Decision: 2026-12-29 — A captured packet is a subclass of `bytes`, not a record with a field for the bytes. AD-19 has the comparison.
- Decision: 2026-12-29 — No crate for the file formats. AD-18 has the comparison.
- Decision: 2026-12-29 — Three stories, in this order. Writing comes before `.pcapng`, because it makes saving a capture possible, which nothing in py-pnet can do today.
- Decision: 2026-12-29 — An independent reviewer compared the plan with both drafts, libpcap 1.10.5, scapy 2.8.0 and `pcap-file` 3.0.0. All of the points are in the plan, also those of a second look at the changes.
- Decision: 2026-12-29 — A script that filters a file works for every link type in 1.1, because the writer takes the link type from the first captured packet.
