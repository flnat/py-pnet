---
id: 1
type: story
title: "Developers read a captured TCP frame"
parent: epic-core-packets
covers: ["E01-REQ-01", "E01-REQ-02", "E01-REQ-03", "E01-REQ-04", "E01-REQ-05", "E01-REQ-06", "E01-REQ-07", "E01-REQ-08", "E01-REQ-09", "E01-REQ-10", "E01-REQ-11"]
okrs: ["OKR-3"]
invariants: ["INV-1", "INV-4", "INV-6", "INV-7"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: []
refined: true
hitl: false
risk: high
---

# Developers read a captured TCP frame

## Description

A developer can turn the raw bytes of a TCP frame into Python objects and read every field.

- **What works:** `Ethernet`, `IPv4` and `TCP`, with their option types, parse one layer at a time. Fields come back as Python values, such as `ipaddress` objects and named constants.
- **What is safe:** bytes from the network can be cut short or wrong. py-pnet raises `PacketError` where pnet would crash.
- **What it lays down:** the shared declaration that all 36 packet types will use, the build settings, and automatic checks on Linux and macOS.
- **What it proves:** that the approach is fast enough, before it is repeated for every other type.

## Requirements

- **E01-REQ-01 — Parse:** WHEN a developer passes bytes that hold a complete header to `parse`, the packet class shall return a packet of that class.
- **E01-REQ-02 — Read fields:** WHEN a developer reads a field, the packet shall return its value in the Python type that the architecture conventions name.
- **E01-REQ-03 — Truncated input:** IF the bytes are shorter than the minimum header, THEN `parse` shall raise `PacketError`.
- **E01-REQ-04 — Malformed field:** IF pnet cannot decode a field, THEN the getter shall raise `PacketError` without writing to stderr.
- **E01-REQ-05 — Payload bounds:** WHEN a developer reads the payload of an IPv4 packet, the packet shall leave out bytes beyond its total length.
- **E01-REQ-06 — Same bytes back:** WHEN a developer calls `bytes` on a parsed packet, the packet shall return the bytes that were parsed.
- **E01-REQ-07 — Named constants:** `py_pnet.packet` shall provide a named Python constant for every pnet constant that belongs to an included packet type.
- **E01-REQ-08 — Speed (OKR-3):** WHEN the benchmark runs, the benchmark shall report the parse speed as a multiple of scapy's speed on the same machine.
- **E01-REQ-09 — Speed floor (OKR-3):** IF the benchmark result is below 5×, THEN the benchmark shall fail.
- **E01-REQ-10 — Stub check:** IF the committed type stub differs from the built module, THEN CI shall fail.
- **E01-REQ-11 — Platforms:** WHEN a change is pushed, CI shall run the packet tests on Linux and macOS as a normal user.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-4` (memory safety), `INV-6` (typed api), `INV-7` (unprivileged packets)
- Must not change: Nothing public exists yet, apart from the scaffold's hello function and command, which this story removes.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E01-REQ-01, 02, 06 | A captured Ethernet, IPv4 and TCP frame with options | Every field matches the known values; `bytes(packet)` equals the input | Automated test on the public API |
| E01-REQ-03 | Every length from 0 to one byte below the minimum header | `PacketError` | Negative test |
| E01-REQ-04, INV-1 | Random bytes into all 5 types, reading every field | A value or `PacketError`; nothing on stderr | Property test |
| E01-REQ-05 | An IPv4 packet followed by Ethernet padding | The payload excludes the padding | Automated test |
| INV-4 | Parse from a buffer, then overwrite the buffer | The packet's fields stay the same | Automated test |
| E01-REQ-07 | pnet's TCP flags, TCP options, EtherTypes, IP protocols and IPv4 options | Each has a named Python constant with the same value | Automated test |
| E01-REQ-08, 09 | The 5-field parse against scapy | The multiple is printed; the run fails below 5× | Benchmark |
| E01-REQ-10, 11, INV-6, INV-7 | A pushed change | Stub check and packet tests pass on Linux and macOS as a normal user | CI run |

Verify: On a machine without root, parse a captured TCP frame layer by layer and print its addresses, ports and options; then parse 10 random bytes and see PacketError.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-core-packets/epic-core-packets.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-1, AD-2, AD-3, AD-5, AD-8, AD-9, AD-10) and Consistency conventions

## Notes

- Decision: 2026-12-27 — This story also moves the build to PyO3 0.30 and Python 3.12, and adds both licence files. The epic needs them and they are no story of their own.
- Extra check for high risk: run the random-bytes test in a release build too, because pnet behaves differently there.
