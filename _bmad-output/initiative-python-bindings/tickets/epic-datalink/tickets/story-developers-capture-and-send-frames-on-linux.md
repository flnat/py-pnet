---
id: 3
type: story
title: "Developers capture and send frames on Linux"
parent: epic-datalink
covers: ["E02-REQ-09", "E02-REQ-10", "E02-REQ-11", "E02-REQ-12", "E02-REQ-13", "E02-REQ-14", "E02-REQ-15", "E02-REQ-16", "E02-REQ-19", "E02-REQ-24"]
okrs: []
invariants: ["INV-1", "INV-2", "INV-3", "INV-4", "INV-5", "INV-6"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md", "_bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md"]
after: [1, 2]
refined: true
hitl: false
risk: high
---

# Developers capture and send frames on Linux

## Description

A developer opens a channel on a Linux interface, sends a frame and receives it at the other end. CI runs these tests as root in a network of its own. The story also corrects the hardware addresses of tunnels and addresses with a label in the interface list.

## Requirements

- **E02-REQ-09 — Open by name:** WHEN a developer passes an interface or its name to `open_channel`, `pnet.datalink` shall return a channel on that interface.
- **E02-REQ-10 — Unknown interface:** IF the interface does not exist or has index 0, THEN `open_channel` shall raise `OSError` with `ENODEV`.
- **E02-REQ-11 — Permission:** IF the system denies access, THEN `open_channel` shall raise `PermissionError` with its `errno`, on Linux and on macOS.
- **E02-REQ-12 — Send and receive:** WHEN a developer sends a frame, a channel on the other end shall return the same bytes from `receive`.
- **E02-REQ-13 — Iterate:** WHILE a channel is open, iterating over it shall yield each frame. WHEN it closes, the iteration shall end.
- **E02-REQ-14 — Close:** WHEN a developer closes a channel or leaves its `with` block, the channel shall release its file. IF a developer then sends or receives, THEN the channel shall raise `ChannelClosedError`.
- **E02-REQ-15 — Large frames:** The channel shall receive a frame of 65,550 bytes complete with the default options.
- **E02-REQ-16 — Interface goes down:** IF the interface goes down, THEN the channel shall raise `OSError` with an `errno`.
- **E02-REQ-19 — Short frame:** IF a frame is shorter than its link header, THEN `send` shall raise `PacketError`.
- **E02-REQ-24 — Privileged tests:** CI shall run the channel tests as root on virtual interfaces only: on Linux for every pull request, on macOS after each merge to `main`.

On macOS, `open_channel` raises `NotImplementedError` until the next story.

## Invariants & Boundaries

- Binding invariants: `INV-1` to `INV-6`
- Must not change: The type stub is the same on Linux and macOS. The tests touch only interfaces that they create, and the loopback interface of their own network.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E02-REQ-09, E02-REQ-12 | Frames of 14 to 1514 bytes through a virtual cable, in both directions | The same bytes | Test as root in CI |
| E02-REQ-12 | Frames with one or two VLAN tags | The same bytes | Test as root in CI |
| E02-REQ-10 | An unknown name; an interface that was deleted | `OSError` with `ENODEV` | Automated test |
| E02-REQ-11, INV-5 | A normal user | `PermissionError` with `EPERM` | Automated test |
| E02-REQ-13 | A loop over a channel that another thread closes | Every frame, then the end of the loop | Test as root in CI |
| E02-REQ-14 | Leaving the `with` block; a failed `open_channel` | The socket is gone; later calls raise `ChannelClosedError` | Test as root in CI |
| E02-REQ-15 | A frame of 65,550 bytes over loopback | The same bytes; one byte more is refused by the system | Test as root in CI |
| E02-REQ-16 | The interface goes down during a wait | `OSError` with `ENETDOWN` | Test as root in CI |
| E02-REQ-19, INV-1 | Frames of 0 and 13 bytes | `PacketError` | Test as root in CI |
| INV-2, INV-3 | A signal during a wait; three threads on one channel | `KeyboardInterrupt` within 1 second; each frame arrives once | Test as root in CI |
| Hardware address | A SIT tunnel; entries of macOS made by hand | `mac` is `None` unless the address has 6 bytes | Test as root in CI, Rust test |
| Label | An address with the label `left0:1` | It belongs to `left0`; no other interface appears | Test as root in CI |

Verify: Send a frame through a virtual cable in CI and compare it byte by byte.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-datalink/epic-datalink.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-6, AD-8, AD-13) and The wait loop
