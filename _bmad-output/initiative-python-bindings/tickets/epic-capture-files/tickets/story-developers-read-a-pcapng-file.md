---
id: 3
type: story
title: "Developers read a .pcapng file"
parent: epic-capture-files
covers: ["E06-REQ-28", "E06-REQ-29", "E06-REQ-30", "E06-REQ-31", "E06-REQ-32", "E06-REQ-33"]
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
- **Everything else:** comments, names, statistics and keys are skipped, and so are blocks that nobody knows yet.

## Requirements

- **E06-REQ-28 — Read .pcapng:** WHEN a developer opens a `.pcapng` file, `PcapReader` shall yield the packets of its enhanced, simple and old packet blocks, each with the link type of its interface.
- **E06-REQ-29 — Times of an interface:** `PcapReader` shall apply the resolution and the offset that an interface states, and leave out parts of a nanosecond.
- **E06-REQ-30 — No time:** IF a packet has no time in the file, THEN `time_ns` shall be `None`.
- **E06-REQ-31 — Sections:** WHEN a new section starts, `PcapReader` shall use its byte order and only its interfaces.
- **E06-REQ-32 — Other blocks:** `PcapReader` shall skip every other block, also one of an unknown type, without keeping it in memory.
- **E06-REQ-33 — Broken blocks:** IF the lengths of a block can't be right, or a packet names an interface that the section doesn't have, THEN `PcapReader` shall raise a `PacketError`.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-4` (memory safety), `INV-6` (typed api), `INV-7` (unprivileged packets)
- Must not change: how `.pcap` files are read.
- The reader looks at the bytes, not at the name of the file.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E06-REQ-28, E06-REQ-31 | Files with random sections, interfaces and packet blocks in both byte orders | The packets that the test put in | Property test |
| E06-REQ-28 | A file that a tool of Wireshark wrote, without personal data | The same bytes, times and sizes as scapy reads | Automated test |
| E06-REQ-29 | Resolutions from seconds to picoseconds in powers of 10 and of 2, with offsets before and after 1970 | The time that exact arithmetic gives, rounded down | Property test |
| E06-REQ-30 | A simple packet block, whole and cut to the limit of its interface | `None`, and only the captured bytes | Automated test |
| E06-REQ-32 | Each known block type, an unknown one, and an unknown one of 1 GiB that the test creates while reading | Only the packets, and the process stays below its memory limit | Automated test in a process of its own with a memory limit |
| E06-REQ-33 | Block lengths that are too small, not a multiple of 4 or different at the end, a captured size beyond the block, an unknown interface | `PacketError` with the exact text | Automated test |
| E06-REQ-08, E06-REQ-10 | A file, cut off after each of its bytes, and a pipe that stays open | The same as for `.pcap` | Automated test |
| INV-1 | Random bytes, and valid files with random changes | A packet or a documented error | Property test |
| INV-6 | The examples in the docs | `mypy --strict` accepts them | Type check |

Verify: Run examples/read_pcap.py on a file that Wireshark saved, and compare its lines with those of tcpdump.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-capture-files/epic-capture-files.md
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-8, AD-18, AD-19) and Consistency conventions

## Notes

- Decision: 2026-12-29 — The names of interfaces and comments on packets can be added later without a breaking change, as fields of `CapturedPacket`.
