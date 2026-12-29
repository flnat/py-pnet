---
id: 1
type: story
title: "Developers read a .pcap file"
parent: epic-capture-files
covers: ["E06-REQ-01", "E06-REQ-02", "E06-REQ-03", "E06-REQ-04", "E06-REQ-05", "E06-REQ-06", "E06-REQ-07", "E06-REQ-08", "E06-REQ-09", "E06-REQ-10", "E06-REQ-11", "E06-REQ-12", "E06-REQ-13", "E06-REQ-14", "E06-REQ-15", "E06-REQ-16", "E06-REQ-36"]
okrs: []
invariants: ["INV-1", "INV-4", "INV-6", "INV-7"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: []
refined: true
hitl: false
risk: medium
---

# Developers read a .pcap file

## Description

A developer opens a capture file with `PcapReader` and loops over its packets. Each one is the captured bytes, so `Ethernet.parse(packet)` works as with a frame from a channel. It also knows its exact time, its link type and its size on the network. Until now, a script had to take the file apart by itself.

- **New:** the module `pnet.pcap` with `PcapReader`, `CapturedPacket` and `LinkType`, and a page about capture files in the documentation.
- **Large files:** the reader goes through the file packet by packet, so its size doesn't matter. It also reads from a pipe, such as `tcpdump -U -w -`. Without `-U`, tcpdump holds packets back.
- **Broken files:** if the end is missing, the developer first gets every whole packet, then an `EOFError`.
- **Not in this story:** `.pcapng` files. Opening one raises an error that says so.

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
- **E06-REQ-36 — Reserved bits:** `PcapReader` shall take the link type of a `.pcap` file from the lower 16 bits of its field. IF one of the reserved bits above them is set, THEN it shall raise a `PacketError`.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-4` (memory safety), `INV-6` (typed api), `INV-7` (unprivileged packets)
- Must not change: the packet classes and the channels.
- The reader gives bytes and never chooses a packet class.
- What a channel returns stays plain bytes in 1.1. It can become a `CapturedPacket` later (AD-19).
- Reading must not need a file on disk: everything also works with an open binary file, such as one from `gzip.open` or `io.BytesIO`.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E06-REQ-01, E06-REQ-02, E06-REQ-04 | Files with random packets in both byte orders and both resolutions, by path and as an open file | The packets that the test put in | Property test |
| E06-REQ-01, E06-REQ-02 | The same files | scapy's `RawPcapReader` gives the same bytes, times and sizes. The packets are below 65,535 bytes, where scapy cuts them | Automated test |
| E06-REQ-01 | A packet above the limit in the file header, and a fraction of one second or more | The whole packet, and the fraction added to the seconds | Automated test |
| E06-REQ-36 | A link type field with the size of a checksum, and one with a reserved bit | Only the lower 16 bits, and a `PacketError` | Automated test |
| E06-REQ-03 | The largest time that the format holds, to the nanosecond | Exactly this number | Automated test |
| E06-REQ-05 | A captured packet, its copy and its pickle | The copy is the same object. The pickle gives the same bytes and numbers | Automated test |
| INV-1 | A link type or an original size outside of its limits, a number instead of the bytes | `ValueError` with the limits, and `TypeError` | Automated test |
| E06-REQ-02 | `Ethernet.parse(packet)`, `packet == data` and `packet[14:]` | The same as with plain bytes. None of the three numbers can be set | Automated test |
| E06-REQ-06 | A stream of 2 GiB that the test creates while reading | The process stays below a fixed limit for its memory | Automated test in a process of its own with a memory limit |
| E06-REQ-07 | Stated lengths of 128 MiB, 128 MiB + 1 and 4 GiB in a small file | `EOFError` for the first, `PacketError` for the others, and no large allocation | Automated test in a process of its own with a memory limit |
| E06-REQ-08 | A file, cut off after each of its bytes | Every whole packet. Then the end if the cut is between two packets, otherwise `EOFError` | Automated test |
| E06-REQ-09 | An empty file, a text file, `.pcapng`, gzip, an unknown version | `EOFError` for the empty file, otherwise a `PacketError` with the exact text | Automated test |
| E06-REQ-10 | A pipe that gets one packet and stays open | The packet arrives while the pipe is open | Automated test with a time limit |
| E06-REQ-11, E06-REQ-12 | Close, `with` and reading afterwards, for a path and for an open file | Only the file from the path is closed. Reading raises `ValueError` | Automated test |
| E06-REQ-13 | A path that doesn't exist, a file object that raises, one in text mode, and a non-blocking pipe without data, raw and buffered | The error of the file, a `TypeError` for text mode and a `BlockingIOError` for no data. Reading goes on after an error of the file | Automated test |
| E06-REQ-13 | A file object that raises `StopIteration` inside a packet, and one that gives a wrong answer | A `RuntimeError` with its cause, and a `TypeError` or `ValueError` with nothing after it | Automated test |
| INV-1 | The contents of a file instead of its path | A `TypeError` that points to `io.BytesIO` | Automated test |
| E06-REQ-14, E06-REQ-16 | The new page and the example, with files for Ethernet, SLL, SLL2, raw IP and an unknown link type | The code prints what the page says | Automated test |
| E06-REQ-15 | The benchmark with packets of 514 bytes | At least 1.5× | Benchmark in CI |
| INV-1 | Two threads that read from one reader | Every packet once, and a `RuntimeError` for a thread that reads or closes in between | Automated test |
| INV-1 | Random bytes, and valid files with random changes | A packet or a documented error | Property test |
| INV-6 | The examples in the docs | `mypy --strict` accepts them | Type check |

Verify: Run examples/read_pcap.py on a file from tcpdump, and compare its lines with those of tcpdump.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-capture-files/epic-capture-files.md
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-1, AD-3, AD-5, AD-8, AD-16, AD-18, AD-19) and Consistency conventions

## Notes

- Decision: 2026-12-29 — The documentation says that the last bytes of a frame can be a checksum, if the upper bits of the link type field say so. py-pnet doesn't cut it off.
- Decision: 2026-12-29 — A loop over a closed channel ends, but a closed reader raises `ValueError`. The documentation says so.
- Decision: 2026-12-29 — Only version 2.4 of the format. Files before 2.3 have the two lengths in the other order, and for 2.3 libpcap has to guess.
