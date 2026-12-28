---
id: 5
type: story
title: "Developers tune a capture on Linux"
parent: epic-datalink
covers: ["E02-REQ-17", "E02-REQ-20", "E02-REQ-21", "E02-REQ-22", "E02-REQ-23"]
okrs: ["OKR-1"]
invariants: ["INV-1", "INV-6"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md", "_bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md"]
after: [3]
refined: true
hitl: false
risk: medium
---

# Developers tune a capture on Linux

## Description

A developer uses promiscuous mode, one protocol only, fanout and an existing socket on Linux, and gets a clear error for them on macOS. Interfaces that carry bare IP packets work like all others, on both systems.

## Requirements

- **E02-REQ-17 — No link header:** WHEN a frame arrives on an interface without a link header, such as `lo0` on macOS or `tun` on Linux, the channel shall return it with a 14-byte Ethernet header and the matching EtherType. IF the interface has a link header other than Ethernet, THEN `open_channel` shall raise `NotImplementedError`.
- **E02-REQ-20 — Linux options:** On Linux, `open_channel` shall offer promiscuous mode, one EtherType without the link header, fanout with 6 types, and an existing socket.
- **E02-REQ-21 — Options on macOS:** IF a developer passes a Linux-only option on macOS, THEN `open_channel` shall raise `NotImplementedError` that names the option.
- **E02-REQ-22 — Existing socket:** WHEN a developer passes `socket_fd`, the developer's own socket shall stay open.
- **E02-REQ-23 — Parity (OKR-1):** The parity test shall report every datalink option and method as bound, or as excluded with a reason.

## Invariants & Boundaries

- Binding invariants: `INV-1`, `INV-6`
- Must not change: The type stub is the same on Linux and macOS. The default of every option keeps the behaviour of the Linux story.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E02-REQ-17 | An IPv4 and an IPv6 packet through a `tun` interface on Linux and a `utun` interface of type `DLT_RAW` on macOS, in both directions | Received with a matching Ethernet header, sent without it; frames of other protocols raise `NotImplementedError` | Test as root in CI |
| E02-REQ-17 | A SIT tunnel on Linux | `NotImplementedError`, except with an `ethertype` | Test as root in CI |
| E02-REQ-20 | A channel with and without `promiscuous=False` | Linux counts one program in promiscuous mode, or none | Test as root in CI |
| E02-REQ-20 | Frames of two protocols, one of them also with a VLAN tag | Only the payloads of the chosen protocol; `send` raises `NotImplementedError` | Test as root in CI |
| E02-REQ-20 | 20 frames to a group of two channels, for each of the 6 types | Each frame arrives once; a channel with other values cannot join | Test as root in CI |
| E02-REQ-20 | `defrag` and `rollover`, alone and together | Linux reports the same flags for the socket | Test as root in CI |
| E02-REQ-21 | Each option on macOS | `NotImplementedError` with its name | Automated test |
| E02-REQ-22 | The channel closes; opening fails | The developer's socket still works | Test as root in CI |
| E02-REQ-22 | A process opens a socket as root and then gives up root | The channel on that socket sends | Test as root in CI |
| E02-REQ-22 | The example of the documentation, started with another group | It receives a frame, and has the user and group 1000 and no other groups | Test as root in CI |
| INV-1 | EtherTypes below 0x600, unknown fanout types, sockets of another kind, files that are no sockets | `ValueError`, or `OSError` with its `errno` | Automated test |
| E02-REQ-23 | The inventory of pnet | Nothing of the datalink family is pending | Automated test |

Verify: Share frames between two channels with fanout; the coverage report shows the datalink family bound.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-datalink/epic-datalink.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-8, AD-9, AD-13)
