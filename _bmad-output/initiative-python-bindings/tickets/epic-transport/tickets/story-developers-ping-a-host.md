---
id: 1
type: story
title: "Developers ping a host over IPv4 and IPv6"
parent: epic-transport
covers: ["E03-REQ-01", "E03-REQ-02", "E03-REQ-03", "E03-REQ-04", "E03-REQ-05", "E03-REQ-06", "E03-REQ-07"]
okrs: []
invariants: ["INV-1", "INV-2", "INV-3", "INV-4", "INV-5", "INV-6"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md", "_bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md"]
after: []
refined: true
hitl: false
risk: high
---

# Developers ping a host over IPv4 and IPv6

## Description

A developer sends an echo request over IPv4 or IPv6 and receives the reply with the address of its sender. `pnet.transport` becomes a public module, and the first tests run as root on GitHub's machines.

## Requirements

- **E03-REQ-01 — Open:** WHEN a developer passes a protocol and an IP version to `open_channel`, `pnet.transport` shall return a channel for that protocol.
- **E03-REQ-02 — Send:** WHEN a developer sends a packet to an address, the channel shall send it with an IP header from the system.
- **E03-REQ-03 — Receive:** WHEN a packet arrives, `receive` shall return its bytes without the IP header, and the address of the sender.
- **E03-REQ-04 — Permission:** IF the system denies raw sockets, THEN `open_channel` shall raise `PermissionError` with its `errno`.
- **E03-REQ-05 — Wrong address:** IF the destination has another IP version than the channel, or an IPv6 zone, THEN `send` shall raise `ValueError`.
- **E03-REQ-06 — Waits:** `send` and `receive` shall use the wait loop of epic-datalink, with exact timeouts.
- **E03-REQ-07 — Malformed packet:** IF a received IPv4 header is malformed, THEN `receive` shall raise `PacketError`, and the channel shall stay usable.

## Invariants & Boundaries

- Binding invariants: `INV-1` to `INV-6`
- Nothing runs as root on a computer that is in use. The tests that need root refuse to start there.
- Must not change: The wait loop, which epic-datalink shares.
- Not in this story: TTL and ECN (S2), whole IPv4 packets, `fileno` and parity (S3), the guide (S4).

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| Root tests | Another network interface on Linux, or a Mac that is not GitHub's | They refuse before the first test runs | Automated test, as a normal user |
| E03-REQ-01, E03-REQ-02, E03-REQ-03 | A ping to `127.0.0.1` and to `::1` | A reply with the same identifier, number and payload, and the address of its sender | Automated test as root |
| E03-REQ-02, E03-REQ-03 | Bytes, a packet object, no bytes and 8192 bytes, over a protocol for experiments | The same bytes arrive | Automated test as root |
| E03-REQ-02 | A packet that is too large | `OSError` with `EMSGSIZE`; the channel stays open | Automated test as root |
| E03-REQ-03 | A packet that doesn't fit into the default queue of macOS | It arrives; if the queue can't grow, opening raises `OSError` | Automated test as root, Rust test |
| E03-REQ-04 | A normal user opens a channel | `PermissionError` with `EPERM` | Automated test |
| E03-REQ-05 | The other IP version, a zone, and text that is no address | `ValueError` | Automated test, with and without a channel |
| E03-REQ-06 | A timeout, Ctrl-C, and `close` from another thread | `TimeoutError` on time, `KeyboardInterrupt` within 1 second, the loop ends | Automated test as root |
| E03-REQ-07 | IPv4 headers that are cut off, too short, too long or of another version | `PacketError`; the next packet arrives | Rust test with an ordinary socket |
| INV-4 | The next packet arrives, or the channel closes | Received bytes stay the same, because they are a copy | By design: `receive` returns Python `bytes` |

Verify: Ping localhost in CI on Linux and macOS, and parse the reply.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-transport/epic-transport.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-3, AD-6, AD-7, AD-8) and The wait loop
- plan — _bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md, sections Python API and Tests
