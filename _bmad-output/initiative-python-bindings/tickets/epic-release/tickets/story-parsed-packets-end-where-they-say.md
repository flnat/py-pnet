---
id: 1
type: story
title: "Parsed packets end where they say"
parent: epic-release
covers: ["E05-REQ-01", "E05-REQ-02", "E05-REQ-03", "E05-REQ-04", "E05-REQ-27"]
okrs: ["OKR-3"]
invariants: ["INV-1", "INV-4", "INV-6"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md", "_bmad-output/initiative-python-bindings/tickets/epic-core-packets/epic-core-packets.md"]
after: []
refined: true
hitl: false
risk: high
---

# Parsed packets end where they say

## Description

Ethernet fills up small frames, so bytes can follow a packet that don't belong to it. Until now, a parsed packet kept them without showing them: two packets with the same fields were not equal, and `len` was too large. Now `parse` leaves these bytes out. The layer around the packet still has them.

## Requirements

- **E05-REQ-01 — Own end:** WHEN a developer parses bytes that go on after the end that the packet itself states, `parse` shall leave out the bytes after that end.
- **E05-REQ-02 — Unknown end:** IF a packet states no end, or one that lies inside its header or after the data, THEN `parse` shall keep all bytes.
- **E05-REQ-03 — Nothing hidden:** IF an IPv4 or IPv6 packet does not state a usable length, THEN its `payload` shall hold all bytes after the header.
- **E05-REQ-04 — Documented:** The documentation shall list every packet type that ends by itself, and show how to put a longer payload into a parsed packet.
- **E05-REQ-27 — Speed (OKR-3):** WHEN the benchmark runs, parsing shall be at least 5 times as fast as with scapy on the same machine.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-4` (memory safety), `INV-6` (typed api)
- Replaces E01-REQ-06 and extends E01-REQ-05. Both change in the same pull request.
- Must not change: what building and `replace` do, and packets inside a message, such as TCP options.
- Not in this story: a new length when `replace` gets a longer payload. The maintainer decides that separately.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E05-REQ-01 | A valid packet of each of the 36 types, with and without filler after it | Types that end by themselves: equal packets, and the same `len`. All others: the filler is in a field. | Automated test for all types |
| E05-REQ-01 | A TCP segment without data in a frame of 60 bytes | The packet equals the one that was sent, and `len` is its `total_length` | Automated test against scapy |
| E05-REQ-02 | Every length that is too small or too large | All bytes are kept | Automated test |
| E05-REQ-02 | An IPv4 `total_length`, an IPv6 `payload_length` and a UDP `length` of 0 | All bytes are kept, except for an IPv6 packet that says "no next header" | Automated test |
| E05-REQ-03 | A large packet with a length of 0 | `payload` holds the whole segment | Automated test |
| E05-REQ-01, INV-1 | Random bytes into all types | A value or `PacketError`. Parsing the bytes of the result gives an equal packet. | Property test |
| E05-REQ-04 | The examples in the docs | They print what they say | Automated test |
| E05-REQ-27, OKR-3 | The benchmark before and after | Above 5× | Benchmark |

Verify: Parse a TCP acknowledgement from a frame of 60 bytes, and compare it with the packet that was built.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-release/epic-release.md
- requirements that change — _bmad-output/initiative-python-bindings/tickets/epic-core-packets/epic-core-packets.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-3, AD-4, AD-14) and Consistency conventions

## Notes

- Decision: 2026-12-29 — The maintainer wants `parse` to leave out the bytes after a packet's own end, at least for ARP, IPv4, IPv6 and UDP.
