---
id: 1
type: story
title: "Waits end on time, on Ctrl-C and on close"
parent: epic-datalink
covers: ["E02-REQ-01", "E02-REQ-02", "E02-REQ-03", "E02-REQ-04", "E02-REQ-05", "E02-REQ-06"]
okrs: []
invariants: ["INV-2", "INV-3"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md", "_bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md"]
after: []
refined: true
hitl: false
risk: high
---

# Waits end on time, on Ctrl-C and on close

## Description

Every wait of a channel ends when its time is over, when the user presses Ctrl-C or when another thread closes the channel. Other Python threads keep running. This story adds no public API. Both channel families build on it.

## Requirements

- **E02-REQ-01 — Timeout:** IF no data arrives before the caller's timeout, THEN the wait loop shall raise `TimeoutError`.
- **E02-REQ-02 — Interrupt:** IF a signal handler raises during a wait on the main thread, THEN the wait loop shall raise that exception within 1 second.
- **E02-REQ-03 — Other threads:** WHILE the wait loop waits, the wait loop shall let other Python threads run.
- **E02-REQ-04 — Close during a wait:** WHEN one thread closes a channel, a wait in another thread shall raise `ChannelClosedError` within 1 second.
- **E02-REQ-05 — Interrupted system call:** IF a system call is interrupted and no signal handler raises, THEN the wait loop shall continue with the remaining time.
- **E02-REQ-06 — Busy receiver:** WHILE another thread holds the receiver, the wait loop shall apply the caller's timeout and check signals.

## Invariants & Boundaries

- Binding invariants: `INV-2` (interpreter stays live), `INV-3` (interruptible waits)
- Must not change: The public API and the type stub.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E02-REQ-01 | Timeouts of 0, 0.05 and 0.25 seconds without data | `TimeoutError` on time; no step longer than 100 ms | Automated test |
| E02-REQ-01 | Negative timeout and NaN | `ValueError` | Automated test |
| E02-REQ-02, INV-3 | A real signal whose handler raises | That exception within 1 second; the channel stays open | Automated test |
| E02-REQ-03, INV-2 | Data that another thread sends only once it has the GIL | The data arrives | Automated test |
| E02-REQ-04 | `close` in another thread, and in a signal handler of the waiting thread | `ChannelClosedError` within 1 second; the file is released when `close` returns | Automated test |
| E02-REQ-05 | Real signals whose handler returns | At least one interrupted system call; the timeout stays the same | Automated test |
| E02-REQ-06 | Another thread uses the receiver for 0.6 seconds | `TimeoutError` or the handler's exception before that | Automated test |

Verify: Run the Rust tests: a wait on a real socket ends on time, on a signal and on close.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-datalink/epic-datalink.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-6, AD-8) and The wait loop
