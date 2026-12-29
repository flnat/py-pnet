---
id: 2
type: story
title: "Developers save packets to a .pcap file"
parent: epic-capture-files
covers: ["E06-REQ-11", "E06-REQ-12", "E06-REQ-13", "E06-REQ-17", "E06-REQ-18", "E06-REQ-19", "E06-REQ-20", "E06-REQ-21", "E06-REQ-22", "E06-REQ-23", "E06-REQ-24", "E06-REQ-25", "E06-REQ-26", "E06-REQ-27"]
okrs: []
invariants: ["INV-1", "INV-6", "INV-7"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: [1]
refined: true
hitl: false
risk: medium
---

# Developers save packets to a .pcap file

## Description

A developer saves packets with `PcapWriter` to a file that tcpdump and Wireshark open. Saving what a channel receives takes a few lines: open both, loop, write.

- **What `write` takes:** bytes, a packet such as `Ethernet`, or a `CapturedPacket` from a reader. The last one keeps its time and its original size, so a script can filter a file.
- **Time:** the current time, unless the developer passes one. The file holds nanoseconds.
- **Existing files:** a path is overwritten, like everywhere in Python. A file that is already open and not at its start raises an error, because a second file header in the middle would make it unreadable.
- **Not in this story:** writing `.pcapng`, and adding to an existing capture.

## Requirements

- **E06-REQ-11 — Closing:** `close` and the end of a `with` block shall close the file only if py-pnet opened it.
- **E06-REQ-12 — Closed:** IF a developer reads from a closed reader or writes to a closed writer, THEN it shall raise a `ValueError`.
- **E06-REQ-13 — Errors of the file:** IF the file raises an error, THEN `PcapReader` and `PcapWriter` shall pass it on unchanged.
- **E06-REQ-17 — Write:** WHEN a developer passes bytes or a packet to `write`, `PcapWriter` shall add it to the file with the current time.
- **E06-REQ-18 — Given values:** WHEN a developer passes `time_ns` or `original_length`, the file shall hold exactly this value.
- **E06-REQ-19 — Copy from a file:** WHEN a developer passes a `CapturedPacket` to `write`, the file shall hold its time and its original length.
- **E06-REQ-20 — Wrong link type:** IF a `CapturedPacket` has another link type than the writer, THEN `write` shall raise a `ValueError`.
- **E06-REQ-21 — Impossible values:** IF the format or libpcap can't hold a time or a size, THEN `write` shall raise a `ValueError` and leave the file as it is.
- **E06-REQ-22 — Other programs:** tcpdump and scapy shall read the same bytes, times and sizes from the file that `PcapWriter` got.
- **E06-REQ-23 — No mixed files:** IF an open file is not at its start, or a path ends in `.pcapng`, THEN `PcapWriter` shall raise a `ValueError` and write nothing.
- **E06-REQ-24 — Flush:** WHEN a developer calls `flush`, other programs shall be able to read every packet written so far.
- **E06-REQ-25 — Threads:** WHILE several threads write to one `PcapWriter` that got a path, the file shall hold each packet in one piece.
- **E06-REQ-26 — Save a capture:** The documentation shall show how to save what a channel receives, in at most 5 lines after the imports.
- **E06-REQ-27 — Short example for writing:** `examples/write_pcap.py` shall write its file without code for the file format.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-6` (typed api), `INV-7` (unprivileged packets)
- Must not change: what `receive` returns.
- The writer keeps no packets back except in the buffer of Python's own file.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E06-REQ-17, E06-REQ-18, E06-REQ-19 | Random packets with random times and sizes, as bytes, as packets and as captured packets | `PcapReader` gives them back | Property test |
| E06-REQ-17 | A packet without a time | A time between the start and the end of the call | Automated test |
| E06-REQ-20 | A captured packet with another link type | `ValueError` that names both | Automated test |
| E06-REQ-21 | Times before 1970 and after the largest one, a packet above the limit of libpcap for its link type, an original size below the captured one, a captured packet without a time | `ValueError`, and the file is unchanged | Automated test |
| E06-REQ-22 | A file with Ethernet packets | tcpdump prints them with their time, and scapy reads the same bytes, times and sizes | Automated test; the one with tcpdump runs where it is installed |
| E06-REQ-23 | A file opened for appending, and a path that ends in `.pcapng` | `ValueError`, and nothing is written | Automated test |
| E06-REQ-24 | Read the file from another process after `flush` | All packets so far | Automated test |
| E06-REQ-11, E06-REQ-12 | Close, `with` and writing afterwards | Only the file from the path is closed. Writing raises `ValueError` | Automated test |
| E06-REQ-13 | A file object that raises, and one that takes only a part of the bytes at a time | The error of the file, and a complete file | Automated test |
| E06-REQ-25 | 8 threads that write to one writer | Every packet is in the file once and in one piece | Automated test |
| E06-REQ-26 | The example that saves a channel | The file holds the frame that the script sent | Test as root in CI |
| E06-REQ-27 | The example script | The reader gives its two packets back | Automated test |
| INV-6 | The examples in the docs | `mypy --strict` accepts them | Type check |

Verify: Run examples/write_pcap.py and open its file with tcpdump.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-capture-files/epic-capture-files.md
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-8, AD-18, AD-20) and Consistency conventions

## Notes

- Decision: 2026-12-29 — `LinkType.ETHERNET` is the default, because every channel of `pnet.datalink` returns Ethernet frames, also on interfaces without Ethernet. Only the Linux option `ethertype` leaves the header out.
