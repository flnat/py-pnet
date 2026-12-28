---
id: 4
type: story
title: "Developers capture and send frames on macOS"
parent: epic-datalink
covers: ["E02-REQ-17", "E02-REQ-18"]
okrs: []
invariants: ["INV-1", "INV-2", "INV-3", "INV-4", "INV-5", "INV-6"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md", "_bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md"]
after: [3]
refined: true
hitl: false
risk: high
---

# Developers capture and send frames on macOS

## Description

The same script works on macOS, also on the loopback interface, whose frames have no link header. GitHub's macOS machines run the tests as root, on the loopback interface and on a pair of virtual interfaces (`feth`).

## Requirements

- **E02-REQ-17 — No link header:** WHEN a frame arrives on an interface without a link header, such as `lo0` on macOS or `tun` on Linux, the channel shall return it with a 14-byte Ethernet header and the matching EtherType. IF the interface has a link header other than Ethernet, THEN `open_channel` shall raise `NotImplementedError`.
- **E02-REQ-18 — Many open files:** IF the next file number is 1024 or higher on macOS, THEN `open_channel` shall raise `OSError` with `EMFILE`.

The requirements of the Linux story hold on macOS too, with these limits of the system:

- E02-REQ-10: an interface that was deleted gives `ENXIO` instead of `ENODEV`.
- E02-REQ-15: the loopback interface takes packets of 16,384 bytes at most.
- E02-REQ-16: only `send` reports an interface that went down. `receive` reports one that was deleted.

## Invariants & Boundaries

- Binding invariants: `INV-1` to `INV-6`
- Must not change: The type stub is the same on Linux and macOS. The tests open only `lo0`, `feth70` and `feth71`, and refuse to run outside of GitHub's machines.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E02-REQ-17 | IPv4, IPv6 and unknown packets as pnet returns them | 14 bytes of header with the matching EtherType | Rust test |
| E02-REQ-17 | An IPv4 and an IPv6 datagram that the system sends over `lo0` | The same | Test as root in CI |
| E02-REQ-17 | The link types Ethernet, `DLT_NULL` and others | The first two are accepted, unknown ones raise `NotImplementedError` | Rust test |
| E02-REQ-18 | 1024 open files | `OSError` with `EMFILE`; with one file less, the channel opens | Test as root in CI, Rust test |
| Sending on `lo0` | IPv4 packets of 28 to 16,384 bytes | A normal socket receives the data, and the channel sees each frame once | Test as root in CI |
| Sending on `lo0` | A frame with another EtherType | `NotImplementedError` | Test as root in CI |
| INV-5 | A normal user | `PermissionError` with `EACCES` | Automated test |
| All cases of the Linux story except the longest frame | A pair of `feth` interfaces instead of the virtual cable | The same, with the limits above | Test as root in CI |

Verify: Send a frame over loopback and over a pair of virtual interfaces on GitHub's macOS machine.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-datalink/epic-datalink.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-6, AD-8, AD-13) and The wait loop
