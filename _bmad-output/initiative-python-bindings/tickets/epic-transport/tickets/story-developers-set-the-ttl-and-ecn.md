---
id: 2
type: story
title: "Developers set the TTL and ECN"
parent: epic-transport
covers: ["E03-REQ-08", "E03-REQ-09", "E03-REQ-10"]
okrs: []
invariants: ["INV-1", "INV-6"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md", "_bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md"]
after: [1]
refined: true
hitl: false
risk: medium
---

# Developers set the TTL and ECN

## Description

A developer sets the TTL and the ECN value of the packets that a channel sends. A traceroute needs the TTL.

## Requirements

- **E03-REQ-08 — TTL and ECN:** WHEN a developer sets a TTL or an ECN value, when opening or later, the channel shall apply it to the packets that it sends from then on.
- **E03-REQ-09 — Failed option:** IF the system refuses a TTL or ECN value, THEN the channel shall raise `OSError`, stay open, and close its socket exactly once.
- **E03-REQ-10 — Invalid TTL:** IF the TTL is not between 1 and 255, THEN the channel shall raise `ValueError`.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-6` (typed api)
- py-pnet sets both options itself (finding 9 in the channel plan).
- Not in this story: reading the TTL and ECN of packets that arrive. Whole IPv4 packets (S3) show them.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E03-REQ-08 | Values given when opening, then changed twice, over IPv4 and IPv6 | A second socket reads the value that was set last from each packet | Automated test as root |
| E03-REQ-08 | A packet to a multicast group | It carries the TTL of the channel | Automated test as root on Linux. On macOS only the option of the socket is read back. |
| E03-REQ-09 | An option that the system refuses | `OSError` with its `errno`; the socket still receives | Rust test with an ordinary socket |
| E03-REQ-10 | 0, 256, a negative and a huge TTL | `ValueError`; the old value stays | Automated test |

Verify: Read both values back from a packet that arrived over loopback.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-transport/epic-transport.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-7, AD-8) and The wait loop
- plan — _bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md, sections Python API and Findings in pnet
