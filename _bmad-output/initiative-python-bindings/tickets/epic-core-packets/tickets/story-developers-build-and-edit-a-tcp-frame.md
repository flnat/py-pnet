---
id: 2
type: story
title: "Developers build and edit a TCP frame"
parent: epic-core-packets
covers: ["E01-REQ-12", "E01-REQ-13", "E01-REQ-14", "E01-REQ-15", "E01-REQ-16", "E01-REQ-17", "E01-REQ-18", "E01-REQ-19", "E01-REQ-20", "E01-REQ-21", "E01-REQ-22", "E01-REQ-23", "E01-REQ-29", "E01-REQ-30"]
okrs: []
invariants: ["INV-1", "INV-4", "INV-6", "INV-7"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: [1]
refined: true
hitl: false
risk: high
---

# Developers build and edit a TCP frame

## Description

A developer can create a valid TCP frame without working out lengths or checksums by hand.

- **Building:** each packet class takes keyword arguments. Omitted lengths and the IPv4 checksum are computed. The TCP checksum needs the IP addresses, so the developer calls `with_checksum`.
- **Control:** a value that the developer passes is always kept, even a wrong one, so test tools can send broken packets on purpose.
- **Editing:** packets never change. `replace` returns a changed copy.
- **Errors:** a value that does not fit raises an error that names the field.

## Requirements

- **E01-REQ-12 — Build:** WHEN a developer calls a packet class with keyword arguments, the class shall return a packet that holds those values.
- **E01-REQ-13 — Lengths:** WHEN a developer omits a length field, the builder shall compute the length.
- **E01-REQ-14 — IPv4 checksum:** WHEN a developer omits the IPv4 checksum, the builder shall compute the checksum.
- **E01-REQ-15 — TCP checksum:** WHEN a developer calls `with_checksum(source, destination)` on a TCP packet, the packet shall return a copy that holds the correct checksum.
- **E01-REQ-16 — Caller wins:** WHEN a developer passes a length or checksum, the builder shall keep the passed value.
- **E01-REQ-17 — Invalid values:** IF a value does not fit its field or the packet is too large, THEN the builder shall raise `PacketError` that names the field.
- **E01-REQ-18 — Wrong types:** IF an argument has the wrong type or an unknown name, THEN the builder shall raise `TypeError`.
- **E01-REQ-19 — Replace:** WHEN a developer calls `replace`, the packet shall return a changed copy.
- **E01-REQ-20 — Replace on parsed packets:** WHEN a developer calls `replace` on a parsed packet, the copy shall differ only in the named fields.
- **E01-REQ-21 — Replace on built packets:** WHEN a developer calls `replace` on a built packet, the copy shall recompute each length and checksum that the developer never passed.
- **E01-REQ-22 — Immutable:** IF a developer assigns to a field, THEN the packet shall raise `AttributeError`.
- **E01-REQ-23 — Equality:** WHEN two packets have the same class and bytes, the packets shall compare equal with equal hashes.
- **E01-REQ-29 — Checksum left open:** WHEN a developer omits a checksum that needs IP addresses, the builder shall set the checksum to zero.
- **E01-REQ-30 — Replace after with_checksum:** WHEN a developer calls `replace` on a packet that `with_checksum` returned, the copy shall recompute the checksum with the same addresses.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-4` (memory safety), `INV-6` (typed api), `INV-7` (unprivileged packets)
- Must not change: Parsing results from the first story.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E01-REQ-12, 13, 14, 15 | A SYN with an MSS option inside IPv4 and Ethernet | Parsing the bytes gives the same values; scapy computes the same lengths and checksums | Automated test |
| E01-REQ-16 | A wrong total length and a wrong checksum passed on purpose | Both values are kept | Automated test |
| E01-REQ-17, INV-1 | A port of 70000; a payload over 65535 bytes in IPv4 | `PacketError` that names the field | Negative test |
| E01-REQ-18 | A string as a port; a misspelled argument | `TypeError` | Negative test |
| E01-REQ-19, 21 | `replace` with a longer payload on a built packet | A new packet with new lengths and checksums; the original is unchanged | Automated test |
| E01-REQ-20 | `replace` of the TTL on a parsed packet | Only the TTL byte differs | Automated test |
| E01-REQ-29, 30 | A TCP packet without a checksum; then `with_checksum` followed by `replace` of the payload | Zero; then the checksum that scapy computes for the new payload | Automated test |
| E01-REQ-22, 23 | Assign to a field; compare and hash two equal packets | `AttributeError`; equal, with equal hashes | Automated test |
| E01-REQ-12, INV-1 | Random valid values for all 5 types | Build, serialise and parse gives the same values | Property test |
| INV-4, INV-6, INV-7 | Overwrite a payload buffer after building; the pushed change | The packet stays the same; stub check and tests pass as a normal user | Automated test and CI run |

Verify: Build a TCP SYN inside IPv4 inside Ethernet, parse the bytes back, and see the same values; confirm the checksums with scapy.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-core-packets/epic-core-packets.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-2, AD-3, AD-4, AD-5, AD-8) and Consistency conventions

## Notes

- Decision: 2026-12-27 — Omitted fields get a default. The IP version is filled in, TTL is 64, and other optional fields are zero. Addresses, ports, the EtherType and the next protocol are required.
- Decision: 2026-12-27 — Field names follow pnet, per the architecture conventions, so the IPv4 field is `next_level_protocol`.
- Extra check for high risk: compare 1,000 random built frames with scapy's output.
