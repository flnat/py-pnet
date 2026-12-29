---
id: 3
type: story
title: "Developers read a .pcapng file"
parent: epic-capture-files
covers: ["E06-REQ-06", "E06-REQ-07", "E06-REQ-08", "E06-REQ-10", "E06-REQ-28", "E06-REQ-29", "E06-REQ-30", "E06-REQ-31", "E06-REQ-32", "E06-REQ-33", "E06-REQ-35"]
okrs: []
invariants: ["INV-1", "INV-4", "INV-6", "INV-7"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: [1]
refined: true
hitl: false
risk: medium
---

# Developers read a .pcapng file

## Description

A developer reads the `.pcapng` files that Wireshark writes by default. The loop is the same as for `.pcap`, and the reader finds out by itself which format a file has.

- **Several interfaces:** a `.pcapng` file can hold packets from several interfaces with different link types. So the link type is on each packet, not on the reader.
- **Times:** each interface can count time in its own unit. `time_ns` is always in nanoseconds. A few packets have no time, and theirs is `None`.
- **Everything else:** comments, names, statistics and keys are skipped, and so are blocks that nobody knows yet, and sections of another version.

## Requirements

- **E06-REQ-06 — Little memory:** WHILE it reads a file of any size, `PcapReader` shall keep at most its read buffer, one packet and the interfaces of one section in memory.
- **E06-REQ-07 — Huge length:** IF the file states more than 128 MiB for one packet, THEN `PcapReader` shall raise a `PacketError` without reserving memory for it.
- **E06-REQ-08 — Cut off:** IF the file ends inside a packet, a block or its header, THEN `PcapReader` shall yield every packet before that and raise `EOFError`.
- **E06-REQ-10 — Streams:** WHEN the bytes of a packet have arrived through a pipe, `PcapReader` shall yield the packet without waiting for more.
- **E06-REQ-28 — Read .pcapng:** WHEN a developer opens a `.pcapng` file, `PcapReader` shall yield the packets of its enhanced, simple and old packet blocks, each with the link type of its interface.
- **E06-REQ-29 — Times of an interface:** `PcapReader` shall apply the resolution and the offset that an interface states, and leave out parts of a nanosecond.
- **E06-REQ-30 — No time:** IF a packet has no time in the file, THEN `time_ns` shall be `None`.
- **E06-REQ-31 — Sections:** WHEN a new section starts, `PcapReader` shall use its byte order and only its interfaces.
- **E06-REQ-32 — Other blocks:** `PcapReader` shall skip every other block, also one of an unknown type, without keeping it in memory.
- **E06-REQ-33 — Broken blocks:** IF the lengths of a block or of an option about time can't be right, an interface states its resolution or its offset twice, or a packet names an interface that the section doesn't have, THEN `PcapReader` shall raise a `PacketError`.
- **E06-REQ-35 — Other versions:** `PcapReader` shall read sections of version 1.0 and 1.2, and skip a section of another version up to the next one. IF it could read no section, THEN it shall raise a `PacketError` at the end of the file. IF a skipped section is cut off, THEN it shall raise `EOFError`.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-4` (memory safety), `INV-6` (typed api), `INV-7` (unprivileged packets)
- Must not change: how `.pcap` files are read.
- The reader looks at the bytes, not at the name of the file.
- Of a block with a packet it keeps only the packet, and of an interface only the link type, the limit and the two options about time. It skips the rest, which can be as large as the block.
- The 16 bits next to the link type of an interface are reserved, and the reader ignores them, as the draft says.
- A simple packet belongs to the first interface of its section, also if there are several. Its size is the smaller one of the original size and the limit of the interface. A limit of 0 means that there is none.
- A resolution can go down to 10^-127 or 2^-127 seconds, and a time can be negative or need 95 bits. `time_ns` is exact, rounded down.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E06-REQ-28, E06-REQ-31 | Files with random sections, interfaces and packet blocks in both byte orders | The packets that the test put in | Property test |
| E06-REQ-28 | A file that a tool of Wireshark wrote, without personal data and with one section and no time offset | The same bytes, times and sizes as scapy reads. scapy ignores the offset, and uses the interfaces of the first section in later ones | Automated test |
| E06-REQ-29 | Every resolution from 0 to 127 in powers of 10 and of 2, the largest time, and offsets over all of their 64 bits | The time that exact arithmetic gives, rounded down | Property test |
| E06-REQ-30 | A simple packet block, whole, cut to the limit of its interface, with a limit of 0, and in a section with two interfaces | `None`, and only the captured bytes. The link type is that of the first interface | Automated test |
| E06-REQ-35 | A section of version 1.2, one of 1.1 or 2.0 between two of 1.0, a file with only a section of 2.0, and the same cut off | The packets of 1.0 and 1.2, then a `PacketError` for the file with only 2.0, and `EOFError` for the one that is cut off | Automated test |
| E06-REQ-06, E06-REQ-07 | A packet and an interface with 1 GiB of options, which the test creates while reading, and a stated size above 128 MiB | The packet, below the memory limit, and a `PacketError` | Automated test in a process of its own with a memory limit |
| E06-REQ-32 | Each known block type, an unknown one, and an unknown one of 1 GiB that the test creates while reading | Only the packets, and the process stays below its memory limit | Automated test in a process of its own with a memory limit |
| E06-REQ-33 | Block lengths that are too small, not a multiple of 4 or different at the end, a captured size beyond the block, an option beyond the block, options about time with a wrong length or stated twice, an unknown interface | `PacketError` with the exact text | Automated test |
| E06-REQ-08, E06-REQ-10 | A file, cut off after each of its bytes, and a pipe that stays open | The same as for `.pcap` | Automated test |
| INV-1 | Random bytes, and valid files with random changes | A packet or a documented error | Property test |
| INV-6 | The examples in the docs | `mypy --strict` accepts them | Type check |

Verify: Run examples/read_pcap.py on a file that Wireshark saved, and compare its lines with those of tcpdump.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-capture-files/epic-capture-files.md
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-8, AD-18, AD-19) and Consistency conventions

## Notes

- Decision: 2026-12-29 — The draft says that a reader must skip a section of another version. If the file has no other section, that would look like an empty capture. So the reader then raises an error at the end.
- Decision: 2026-12-29 — The names of interfaces and comments on packets can be added later without a breaking change, as fields of `CapturedPacket`.
