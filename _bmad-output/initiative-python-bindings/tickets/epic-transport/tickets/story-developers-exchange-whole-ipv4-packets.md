---
id: 3
type: story
title: "Developers exchange whole IPv4 packets"
parent: epic-transport
covers: ["E03-REQ-11", "E03-REQ-12", "E03-REQ-13", "E03-REQ-14"]
okrs: ["OKR-1"]
invariants: ["INV-1", "INV-4", "INV-6"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md", "_bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md"]
after: [1]
refined: true
hitl: false
risk: high
---

# Developers exchange whole IPv4 packets

## Description

A developer sends and receives IPv4 packets with their header, and gets the same bytes on Linux and macOS. The story also adds `fileno`, which the channel plan lists, and closes the parity of the transport channels.

## Requirements

- **E03-REQ-11 — Whole packets:** WHERE a developer opens a channel with `whole_packets=True`, the channel shall send and return IPv4 packets with their header.
- **E03-REQ-12 — Same packet on both systems:** WHEN a whole IPv4 packet arrives on macOS, `receive` shall return the total length, flags and fragment offset that the sender set.
- **E03-REQ-13 — No IPv6 packets:** IF a developer combines `whole_packets=True` with IP version 6, THEN `open_channel` shall raise `ValueError`.
- **E03-REQ-14 — Parity (OKR-1):** The parity test shall report every transport option and method as bound, or as excluded with a reason.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-4` (memory safety), `INV-6` (typed api)
- py-pnet corrects the header itself (finding 6 in the channel plan).
- Not in this story: whole IPv6 packets. pnet has no such channel.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E03-REQ-11, E03-REQ-12 | Packets of 20 to 8192 bytes with the DF flag, a TTL, an ECN value and an identification, and one with options | Every field and the payload arrive as they were sent, apart from the checksum, which the system computes again | Automated test as root |
| E03-REQ-11 | A wrong checksum, and an identification of 0 without the DF flag | Both systems send the right checksum, and choose another identification | Automated test as root |
| E03-REQ-11 | A destination of `send` that differs from the one in the header | The header stays as it is. Linux takes the route to the destination of `send`, macOS the one to the address in the header. | Automated test as root |
| E03-REQ-12 | The header as macOS delivers it, for lengths that look the same in both byte orders | The original bytes; an intact header stays as it is | Rust test |
| E03-REQ-12 | A socket without the correction on macOS | It still shows the changed header, so the correction is needed | Automated test as root |
| INV-1 | A packet to send with fewer than 20 bytes, a cut-off packet that arrives | `PacketError`; the channel stays usable | Automated test as root, Rust test |
| E03-REQ-11 | A packet to send whose total length is larger than the packet | Linux corrects it. macOS refuses it with `EINVAL`, and the channel stays usable. | Automated test as root |
| E03-REQ-13 | `whole_packets=True` with IP version 6 | `ValueError` | Automated test |
| E03-REQ-14 | The inventory of pnet | Every transport entry is bound or excluded with a reason; the report says "transport bound" | Parity test |
| Channel plan | `select` with a channel, before and after a packet arrives | Not ready, then ready | Automated test as root |
| Channel plan | A closed channel in a selector of `selectors` | `fileno` returns -1, so the selector can forget it | Automated test as root |

Verify: Send a packet with the DF flag over loopback in CI and compare every header field except the checksum; the coverage report shows the transport family bound.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-transport/epic-transport.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-3, AD-7, AD-8, AD-11)
- plan — _bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md, sections Python API and Findings in pnet 0.35.0
