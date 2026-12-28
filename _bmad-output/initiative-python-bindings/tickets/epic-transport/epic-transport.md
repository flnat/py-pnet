---
type: epic
title: "Send and receive over raw transports"
parent: initiative-python-bindings
covers: ["CAP-3", "E03"]
okrs: ["OKR-1"]
invariants: ["INV-1", "INV-2", "INV-3", "INV-4", "INV-5", "INV-6"]
sources: [_bmad-output/initiative-python-bindings/initiative-python-bindings.md, _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md]
companions: [_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, _bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md]
after: []
refined: true
status: done
risk: medium
---

# Send and receive over raw transports

## Description

Adds raw IP channels, so a script can ping a host without building an Ethernet frame.

## Outcome

A developer exchanges ICMP, ICMPv6, TCP, UDP or whole IPv4 packets without handling Ethernet.

## OKRs

| ID | Measure | Baseline | Passable | Good | Excellent | How Measured | Owning Stories |
|---|---|---|---|---|---|---|---|
| OKR-1 | Share of the 36 pnet packet types and 2 channel families usable from Python | 0 | 100% of both, every field readable and settable | Passable, plus every constant and checksum helper | Parity with a new pnet release within 30 days | Coverage test against an inventory of pnet's source; every CI run | S3 |

## Invariants

- **INV-1 — No panics:** IF input bytes, field values or payload sizes are invalid, THEN py-pnet shall raise a documented Python exception.
- **INV-2 — Interpreter stays live:** py-pnet shall release the GIL during every blocking channel operation.
- **INV-3 — Interruptible waits:** IF the user presses Ctrl-C during a blocking receive on the main thread, THEN py-pnet shall raise `KeyboardInterrupt` within 1 second.
- **INV-4 — Memory safety:** py-pnet shall keep every packet object valid after its channel receives another packet or closes.
- **INV-5 — Permission errors:** IF the operating system denies raw network access, THEN py-pnet shall raise `PermissionError`.
- **INV-6 — Typed API:** py-pnet shall ship a type stub for every public name.

## Requirements

- **E03-REQ-01 — Open:** WHEN a developer passes a protocol and an IP version to `open_channel`, `pnet.transport` shall return a channel for that protocol.
- **E03-REQ-02 — Send:** WHEN a developer sends a packet to an address, the channel shall send it with an IP header from the system.
- **E03-REQ-03 — Receive:** WHEN a packet arrives, `receive` shall return its bytes without the IP header, and the address of the sender.
- **E03-REQ-04 — Permission:** IF the system denies raw sockets, THEN `open_channel` shall raise `PermissionError` with its `errno`.
- **E03-REQ-05 — Wrong address:** IF the destination has another IP version than the channel, or an IPv6 zone, THEN `send` shall raise `ValueError`.
- **E03-REQ-06 — Waits:** `send` and `receive` shall use the wait loop of epic-datalink, with exact timeouts.
- **E03-REQ-07 — Malformed packet:** IF a received IPv4 header is malformed, THEN `receive` shall raise `PacketError`, and the channel shall stay usable.
- **E03-REQ-08 — TTL and ECN:** WHEN a developer sets a TTL or an ECN value, when opening or later, the channel shall apply it to the packets that it sends from then on.
- **E03-REQ-09 — Failed option:** IF the system refuses a TTL or ECN value, THEN the channel shall raise `OSError`, stay open, and close its socket exactly once.
- **E03-REQ-10 — Invalid TTL:** IF the TTL is not between 1 and 255, THEN the channel shall raise `ValueError`.
- **E03-REQ-11 — Whole packets:** WHERE a developer opens a channel with `whole_packets=True`, the channel shall send and return IPv4 packets with their header.
- **E03-REQ-12 — Same packet on both systems:** WHEN a whole IPv4 packet arrives on macOS, `receive` shall return the total length, flags and fragment offset that the sender set.
- **E03-REQ-13 — No IPv6 packets:** IF a developer combines `whole_packets=True` with IP version 6, THEN `open_channel` shall raise `ValueError`.
- **E03-REQ-14 — Parity (OKR-1):** The parity test shall report every transport option and method as bound, or as excluded with a reason.
- **E03-REQ-15 — Documentation:** The documentation shall hold a ping and a traceroute, and shall say that macOS never delivers TCP or UDP to a raw socket.

## Story Coverage Matrix

The maintainer agreed to the stories on 2026-12-27.

| Story | Chunky Vertical Slice | Requirements Covered | Binding Invariants | OKRs Moved | After | Testable without root |
|---|---|---|---|---|---|---|
| **S1** | Developers ping a host over IPv4 and IPv6 | E03-REQ-01, E03-REQ-02, E03-REQ-03, E03-REQ-04, E03-REQ-05, E03-REQ-06, E03-REQ-07 | INV-1 to INV-6 | — | E02 S1, and the root step of E02 S3 | Permission, wrong address, malformed packets |
| **S2** | Developers set the TTL and ECN | E03-REQ-08, E03-REQ-09, E03-REQ-10 | INV-1, INV-6 | — | S1 | Invalid TTL |
| **S3** | Developers exchange whole IPv4 packets | E03-REQ-11, E03-REQ-12, E03-REQ-13, E03-REQ-14 | INV-1, INV-4, INV-6 | OKR-1 | S1 | The macOS correction on recorded bytes, IPv6, parity |
| **S4** | Developers follow the ping and traceroute guide | E03-REQ-15 | INV-5, INV-6 | — | S2, S3 | Everything except the examples that open a channel |

S2 and S3 can swap places. Both change the same file, so they run one after another.

## Done when

- A script pings localhost and gets a typed reply, on Linux and on macOS.
- The coverage test reports the transport channel family as bound (OKR-1).
- A packet shorter than its header raises `PacketError` and does not end the program (INV-1).

## Boundaries

- Non-goal: layer 3 over IPv6. pnet has no such channel.

## References

- parent — _bmad-output/initiative-python-bindings/initiative-python-bindings.md, section Capabilities
- prd — _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md, section Epic map
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, section Capability map

## Notes

- Result: 2026-12-28 — Done, with #24, #26, #27 and #28. Raw IP channels work on Linux and macOS, and the parity test reports the transport family as bound. The IPv4 ping from the guide also works with the package `0.2.0a4` from PyPI, on Linux (run 52384847188) and on macOS (run 52384847253, attempt 3). Not verified: traffic over a real network. The result files name smaller gaps.
- Finding: 2026-12-28 — macOS treats whole packets and incoming pings differently from Linux. It takes the route to the address in the header instead of the one that `send` gets, and never delivers IPv4 echo requests. Root tests confirm both, and the guide says so.
- Decision: 2026-12-27 — The maintainer agreed to [channels-plan.md](../epic-datalink/channels-plan.md), which holds the Python API, the test plan and the findings in pnet. The architecture spine describes the wait loop that this epic uses.
- Finding: 2026-12-27 — The double close is real in pnet's source, and a TTL of 0 triggers it on Linux. py-pnet sets both options itself (finding 9 in the plan).
- Finding: 2026-12-27 — The IPv4 length on macOS is wrong. A recorded reply with 26 payload bytes came out with 6. py-pnet corrects the header itself (finding 6 in the plan).
- Finding: 2026-12-27 — macOS gives a raw socket a queue of 8192 bytes, and drops a packet without an error if it and the address of its sender don't fit. pnet leaves it at that. On IPv4, packets of more than 8176 bytes with their header never arrived. py-pnet raises the queue to 262144 bytes.
- Assumption: The ping to localhost under "Done when" runs on GitHub's macOS machines. The maintainer's Mac drops pings to itself.
