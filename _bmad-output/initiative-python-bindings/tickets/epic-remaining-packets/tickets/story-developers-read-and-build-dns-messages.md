---
id: 5
type: story
title: "Developers read and build DNS messages"
parent: epic-remaining-packets
covers: ["E04-REQ-01", "E04-REQ-03", "E04-REQ-09", "E04-REQ-10", "E04-REQ-11"]
okrs: ["OKR-1"]
invariants: ["INV-1", "INV-4", "INV-6", "INV-7"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: [4]
refined: true
hitl: true
risk: high
---

# Developers read and build DNS messages

## Description

A developer reads questions, answers, authorities and additional records from real DNS messages, and builds them.

- **New types:** `DNS`, `DNSQuery` and `DNSResponse`.
- **Not from pnet:** py-pnet finds the names, the section boundaries and the codes itself (AD-12), because pnet returns wrong records for most answers.
- **Names:** text such as `example.com`. The root is `.`, and special bytes are escaped as in zone files.
- **Hostile messages:** names can point to themselves or form a loop. Reading them raises `PacketError` after a limited amount of work.

## Requirements

- **E04-REQ-01 — Types:** `pnet.packet` shall provide the other 21 packet types and the aliases `IPv6HopByHop` and `IPv6Destination`, with a named Python constant for every pnet constant that belongs to them.
- **E04-REQ-03 — Computed lengths:** WHEN a developer omits a length, a count or a presence bit, the builder shall compute it.
- **E04-REQ-09 — DNS sections:** The DNS message shall return the questions, answers, authorities and additional records that its four counts announce, with compressed and uncompressed names.
- **E04-REQ-10 — DNS codes:** The DNS message shall return every operation code and response code as an `int`, including those that pnet does not know.
- **E04-REQ-11 — Reference:** The API reference shall list every added class and constant.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-4` (memory safety), `INV-6` (typed api), `INV-7` (unprivileged packets)
- Must not change: The behaviour of the types that are already bound.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E04-REQ-01, E04-REQ-09 | A message with an entry in every section and all fields set | Every field matches; built bytes equal the sample | Automated test |
| E04-REQ-09 | The samples in `pnet-findings.md` that pnet gets wrong | The right records in the right sections; the bytes stay the same | Automated test |
| E04-REQ-09 | 300 random messages from scapy, with and without compression | Every record equals scapy's; the message built from them has the same bytes | Automated test |
| E04-REQ-09 | Names that loop, point ahead, jump more than 128 times or have more than 255 bytes | `PacketError` names the section | Automated test |
| E04-REQ-09 | Valid messages with damaged bytes; messages that are cut off | A value or `PacketError` | Property test |
| E04-REQ-03 | Replace a section of a built and of a parsed message | A computed count follows; a parsed one stays until `None` is passed; other sections keep their records | Automated test |
| E04-REQ-10 | Operation code 4, response code 9 | The numbers | Automated test |
| E04-REQ-11 | The API reference | It lists every public name | Automated test |
| INV-1, INV-4 | Random bytes into the new types; overwrite the source buffer | A value or `PacketError`; fields stay the same | Property test |
| INV-6, INV-7 | A pushed change | Stub check and tests pass as a normal user | CI run |

Verify: Parse an answer with 3 records and EDNS, a negative answer, an mDNS answer and a NOTIFY, and compare every record with scapy; the coverage report shows 36 of 36 types.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-remaining-packets/epic-remaining-packets.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-2, AD-4, AD-5, AD-11) and Consistency conventions
