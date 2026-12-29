---
id: 2
type: story
title: "Developers save packets to a .pcap file"
parent: epic-capture-files
covers: ["E06-REQ-11", "E06-REQ-12", "E06-REQ-13", "E06-REQ-17", "E06-REQ-18", "E06-REQ-19", "E06-REQ-20", "E06-REQ-21", "E06-REQ-22", "E06-REQ-23", "E06-REQ-24", "E06-REQ-25", "E06-REQ-26", "E06-REQ-27", "E06-REQ-34", "E06-REQ-37"]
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
- **Link type:** the first `CapturedPacket` decides, so the script also works for cooked and raw IP captures. For bytes and packets it is Ethernet, unless the developer passes another one.
- **Time:** the current time, unless the developer passes one. The file holds nanoseconds. A packet that was parsed or changed has no time any more, so the documentation shows `file.write(frame, time_ns=packet.time_ns)`. It also says that `None` means "now" there.
- **Existing files:** a path is overwritten, like everywhere in Python. A file that is already open and not at its start raises an error, because a second file header in the middle would make it unreadable.
- **Not in this story:** writing `.pcapng`, and adding to an existing capture.

## Requirements

- **E06-REQ-11 — Closing:** `close` and the end of a `with` block shall close the file only if py-pnet opened it.
- **E06-REQ-12 — Closed:** IF a developer reads from a closed reader or writes to a closed writer, THEN it shall raise a `ValueError`.
- **E06-REQ-13 — Errors of the file:** IF the file raises an error, THEN `PcapReader` and `PcapWriter` shall pass it on unchanged. Only a `StopIteration` shall become a `RuntimeError` with the original as its cause, because a loop would take it for the end. The reader can go on after an error. IF the file returns something other than bytes, or more than the reader asked for, THEN the reader shall raise an error and be at its end, because bytes are missing. After an error of the file, the writer shall raise a `ValueError` from `write` and `flush`, and `close` shall write nothing more, because the file can end in the middle of a packet.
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
- **E06-REQ-34 — Empty captures:** WHEN a developer passes a link type, `PcapWriter` shall write the file header at once, otherwise with the first packet, `flush` or `close`. So a capture without packets is a valid file.
- **E06-REQ-37 — Calls from inside:** IF the same thread calls a writer again while it writes, for example in a signal handler, THEN the writer shall raise a `RuntimeError`, as Python's own files do.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-6` (typed api), `INV-7` (unprivileged packets)
- Must not change: what `receive` returns.
- The writer keeps no packets back except in the buffer of Python's own file.
- It checks all arguments before it opens a path, because opening empties an existing file. If the header can't be written, it closes the path again.
- The documentation recommends `link_type` to everybody who writes to a pipe or calls `flush` early. Without it, a reader on the other end waits for the header until the first packet.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E06-REQ-17, E06-REQ-18, E06-REQ-19 | Random packets with random times and sizes, as bytes, as packets and as captured packets | `PcapReader` gives them back | Property test |
| E06-REQ-17 | A packet without a time | A time between the start and the end of the call | Automated test |
| E06-REQ-20 | A copy of an Ethernet, a cooked and a raw IP capture with a loop of `write` | A file with the same packets and the same link type | Automated test |
| E06-REQ-20 | A captured packet with another link type than the argument, than the first packet, and after `flush` of an empty file | `ValueError` that names both, and the file is unchanged. `link_type` is `None` before the first packet | Automated test |
| E06-REQ-34 | Close, `flush` and leave a `with` block without a packet, with and without a link type | A file that tcpdump and `PcapReader` read as empty | Automated test |
| E06-REQ-21 | Times before 1970 and after the largest one, a packet above the limit of libpcap for its link type, an argument `original_length` below the size of the packet, a captured packet without a time | `ValueError`, and the file is unchanged | Automated test |
| E06-REQ-19 | A captured packet whose original size is below the captured one | The file holds both sizes as they were | Automated test |
| E06-REQ-22 | A file with Ethernet packets of at least 1 byte | tcpdump prints them with their time in microseconds, and scapy reads the same bytes, times and sizes | Automated test; the one with tcpdump runs where it is installed |
| E06-REQ-22 | A USBPcap packet above 262,144 bytes, copied with `tcpdump -r file -w copy` | The copy holds all of its bytes. tcpdump doesn't print a packet of this size | Automated test; runs where tcpdump is installed |
| E06-REQ-21, E06-REQ-20 | A link type outside of 16 bits, and a first `write` that is refused | `ValueError`. After the refused `write`, `link_type` is still `None` | Automated test |
| E06-REQ-23 | A file opened for appending, a path that ends in `.pcapng`, and wrong arguments with the path of an existing file | An error, and the existing file is unchanged | Automated test |
| E06-REQ-23 | A pipe | The reader on the other end gets every packet | Automated test |
| E06-REQ-24 | Read the file from another process after `flush` | All packets so far | Automated test |
| E06-REQ-11, E06-REQ-12 | Close, `with` and writing afterwards | Only the file from the path is closed. Writing raises `ValueError` | Automated test |
| E06-REQ-13 | A file object that raises, and one that takes only a part of the bytes at a time | The error of the file, and a complete file for the second one | Automated test |
| E06-REQ-13 | A disk that is full in the middle of a packet, for a path, a buffered and an unbuffered file, and in the header | The error of the file. After it, `write` and `flush` raise a `ValueError`. `close` adds nothing. If the file raises an error in `close` too, it is passed on, both are closed, and another `close` does nothing | Automated test |
| E06-REQ-13 | A file in text mode, and one that is open only for reading | A `TypeError` and the error of the file from the constructor, also without a link type | Automated test |
| E06-REQ-37 | A signal handler and a file object that call the writer while it writes | `RuntimeError`, and no thread waits forever | Automated test with a time limit |
| E06-REQ-25 | 8 threads that write to one writer | Every packet is in the file once and in one piece | Automated test |
| E06-REQ-25 | `close` next to threads that write without a pause, to /dev/null | `close` returns | Automated test with a time limit |
| E06-REQ-25 | A signal handler that writes, waits for a thread behind its own one, or does both in either order | All packets are in the file, and the handler's thread goes on after it | Automated test with a time limit |
| E06-REQ-13 | A file object that raises `StopIteration` | A `RuntimeError` with its cause, also in `map(writer.write, packets)` | Automated test |
| E06-REQ-26 | The example that saves a channel | The file holds the frame that the script sent | Test as root in CI |
| E06-REQ-27 | The example script | The reader gives its two packets back | Automated test |
| INV-6 | The examples in the docs | `mypy --strict` accepts them | Type check |

Verify: Run examples/write_pcap.py and open its file with tcpdump.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-capture-files/epic-capture-files.md
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-8, AD-18, AD-20) and Consistency conventions

## Notes

- Decision: 2026-12-29 — Bytes and packets mean Ethernet, because every channel of `pnet.datalink` returns Ethernet frames, also on interfaces without Ethernet. Only the Linux option `ethertype` leaves the header out.
- Decision: 2026-12-29 — Threads that write wait for each other. For the reader, a second thread gets an error, because it would only get some of the packets.
- Decision: 2026-12-29 — A test showed that tcpdump 4.99.1 prints "Invalid header" instead of a packet whose original size is below the captured one, and then goes on. The draft allows a writer to keep such a size if it came from a file, and scapy reads the packet.
