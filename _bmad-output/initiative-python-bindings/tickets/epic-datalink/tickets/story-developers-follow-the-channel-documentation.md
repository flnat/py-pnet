---
id: 6
type: story
title: "Developers follow the channel documentation"
parent: epic-datalink
covers: ["E02-REQ-25"]
okrs: []
invariants: ["INV-5", "INV-6"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md", "_bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md"]
after: [4, 5]
refined: true
hitl: false
risk: low
---

# Developers follow the channel documentation

## Description

A developer finds out from the documentation how to list interfaces, capture and send, and what differs between Linux and macOS. Every example runs in CI.

## Requirements

- **E02-REQ-25 — Documentation:** The documentation shall show how to list interfaces, capture and send, and shall name the differences between Linux and macOS.

## Invariants & Boundaries

- Binding invariants: `INV-5` (permission errors), `INV-6` (typed api)
- The recipes stay the place for these examples. There is no page of its own.
- Must not change: the package and the workflows.
- Not in this story: raw IP channels, which `docs/channels.md` covers.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E02-REQ-25 | The example that lists interfaces | It prints what the page says | Automated test |
| E02-REQ-25 | The capture example, an IPv4 packet and a frame of another protocol, on Linux and macOS | It prints the addresses of the packet and runs until Ctrl-C | Test as root in CI |
| E02-REQ-25 | The example that sends, on the loopback interface of Linux and macOS | It captures the frame that it sent | Test as root in CI |
| E02-REQ-25 | The example for one protocol, on Linux | The same as for the capture example | Test as root in CI |
| E02-REQ-25 | The fanout example, started twice, and 20 connections with packets in both directions, on Linux | Each packet arrives once, and all packets of a connection in the same process | Test as root in CI |
| E02-REQ-25 | The example without root, on Linux | It receives a frame without any right of root | Test as root in CI |
| E02-REQ-25 | A new example that opens a channel | The tests fail until it has a test too | Test as root in CI |

Verify: Run the examples of the documentation in CI.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-datalink/epic-datalink.md, section Requirements
- plan — _bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md, sections Python API and Tests
