---
type: epic
title: "Parse and build core packets"
parent: initiative-python-bindings
covers: ["CAP-1", "E01"]
okrs: ["OKR-1", "OKR-3"]
invariants: ["INV-1", "INV-4", "INV-6", "INV-7"]
sources: [_bmad-output/initiative-python-bindings/initiative-python-bindings.md, _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md]
companions: [_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md]
after: []
refined: true
status: done
risk: high
---

# Parse and build core packets

## Description

Gives a developer Python classes for the 15 packet types behind everyday network tasks. It sets the packet pattern that the other 21 types copy, and starts automatic checks on Linux and macOS.

## Outcome

A developer parses and builds the 15 everyday packet types without root.

## OKRs

| ID | Measure | Baseline | Passable | Good | Excellent | How Measured | Owning Stories |
|---|---|---|---|---|---|---|---|
| OKR-1 | Share of the 36 pnet packet types and 2 channel families usable from Python | 0 | 100% of both, every field readable and settable | Passable, plus every constant and checksum helper | Parity with a new pnet release within 30 days | Coverage test against an inventory of pnet's source; every CI run | S3 |
| OKR-3 | Parse Ethernet, IPv4 and TCP headers and read 5 fields, compared with scapy on the same machine | Unknown | 5× | 20× | 50× | Benchmark in the repository; every release | S1 |

## Invariants

- **INV-1 — No panics:** IF input bytes, field values or payload sizes are invalid, THEN py-pnet shall raise a documented Python exception.
- **INV-4 — Memory safety:** py-pnet shall keep every packet object valid after its channel receives another packet or closes.
- **INV-6 — Typed API:** py-pnet shall ship a type stub for every public name.
- **INV-7 — Unprivileged packets:** py-pnet shall parse and build packets without elevated privileges.

## Requirements

- **E01-REQ-01 — Parse:** WHEN a developer passes bytes that hold a complete header to `parse`, the packet class shall return a packet of that class.
- **E01-REQ-02 — Read fields:** WHEN a developer reads a field, the packet shall return its value in the Python type that the architecture conventions name.
- **E01-REQ-03 — Truncated input:** IF the bytes are shorter than the minimum header, THEN `parse` shall raise `PacketError`.
- **E01-REQ-04 — Malformed field:** IF pnet cannot decode a field, THEN the getter shall raise `PacketError` without writing to stderr.
- **E01-REQ-05 — Payload bounds:** WHEN a developer reads the payload of an IPv4 packet, the packet shall leave out bytes beyond its total length. IF the total length ends inside the header, THEN the payload shall be all bytes after the header.
- **E01-REQ-06 — Own bytes back:** WHEN a developer calls `bytes` on a parsed packet, the packet shall return the bytes that were parsed, up to the end that the packet itself states.
- **E01-REQ-07 — Named constants:** `pnet.packet` shall provide a named Python constant for every pnet constant that belongs to an included packet type.
- **E01-REQ-08 — Speed (OKR-3):** WHEN the benchmark runs, the benchmark shall report the parse speed as a multiple of scapy's speed on the same machine.
- **E01-REQ-09 — Speed floor (OKR-3):** IF the benchmark result is below 5×, THEN the benchmark shall fail.
- **E01-REQ-10 — Stub check:** IF the committed type stub differs from the built module, THEN CI shall fail.
- **E01-REQ-11 — Platforms:** CI shall run the packet tests as a normal user, on Linux for every pull request and on Linux and macOS after each merge to `main`.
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
- **E01-REQ-24 — Everyday types:** `pnet.packet` shall provide Ethernet, VLAN, ARP, IPv4, IPv4 option, IPv6, TCP, TCP option, UDP, ICMP, ICMP echo request, ICMP echo reply, ICMP destination unreachable, ICMP time exceeded and ICMPv6.
- **E01-REQ-25 — ICMP checksum:** WHEN a developer omits the checksum of an ICMP packet, the builder shall compute the checksum.
- **E01-REQ-26 — UDP and ICMPv6 checksums:** WHEN a developer calls `with_checksum(source, destination)` on a UDP or ICMPv6 packet, the packet shall return a copy that holds the correct checksum.
- **E01-REQ-27 — Parity check (OKR-1):** IF a pnet packet type, field, constant or checksum helper is neither bound, nor pending with an epic, nor excluded with a reason, THEN the parity test shall fail.
- **E01-REQ-28 — Round trips (OKR-1):** IF an included packet type has no round-trip test, THEN the parity test shall fail.
- **E01-REQ-29 — Checksum left open:** WHEN a developer omits a checksum that needs IP addresses, the builder shall set the checksum to zero.
- **E01-REQ-30 — Replace after with_checksum:** WHEN a developer calls `replace` on a packet that `with_checksum` returned, the copy shall recompute the checksum with the same addresses.
- **E01-REQ-31 — Wheels:** WHEN a release is built, the workflow shall produce wheels for Linux (glibc) and macOS on x86_64 and arm64, and a source package.
- **E01-REQ-32 — Package test:** IF the tests fail against an installed wheel or source package, THEN the workflow shall upload nothing.
- **E01-REQ-33 — Tagged upload:** WHEN a release pull request is merged, the workflow shall upload the packages to PyPI through trusted publishing. IF the tag differs from the package version, THEN the workflow shall upload nothing.
- **E01-REQ-34 — Project page:** The README shall hold install instructions and examples that a test runs.

## Story Coverage Matrix

| Story | Chunky Vertical Slice | Requirements Covered | Binding Invariants | OKRs Moved |
|---|---|---|---|---|
| **S1** | Developers read a captured TCP frame | E01-REQ-01, E01-REQ-02, E01-REQ-03, E01-REQ-04, E01-REQ-05, E01-REQ-06, E01-REQ-07, E01-REQ-08, E01-REQ-09, E01-REQ-10, E01-REQ-11 | INV-1, INV-4, INV-6, INV-7 | OKR-3 |
| **S2** | Developers build and edit a TCP frame | E01-REQ-12, E01-REQ-13, E01-REQ-14, E01-REQ-15, E01-REQ-16, E01-REQ-17, E01-REQ-18, E01-REQ-19, E01-REQ-20, E01-REQ-21, E01-REQ-22, E01-REQ-23, E01-REQ-29, E01-REQ-30 | INV-1, INV-4, INV-6, INV-7 | — |
| **S3** | Developers use every everyday packet type | E01-REQ-24, E01-REQ-25, E01-REQ-26, E01-REQ-27, E01-REQ-28 | INV-1, INV-4, INV-6, INV-7 | OKR-1 |

## Done when

- A TCP, IPv4 and Ethernet frame built from keyword arguments parses back to the same values.
- The parity test reports 15 of 36 packet types bound, and every gap has an owner (OKR-1).
- The benchmark reports at least 5× scapy (OKR-3).
- The random-bytes tests pass for all 15 types in a release build (INV-1).
- CI passes on Linux and macOS as a normal user (INV-7).

## Boundaries

- Non-goal: opening sockets or listing interfaces, owned by epic-datalink and epic-transport.
- Non-goal: the other 21 packet types, owned by epic-remaining-packets.
- Non-goal: parsing nested layers automatically. The developer parses each layer.

## References

- parent — _bmad-output/initiative-python-bindings/initiative-python-bindings.md, section Capabilities
- prd — _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md, section Epic map
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, section Capability map

## Notes

- Decision: 2026-12-29 — The maintainer changed E01-REQ-06 after the epic was done. Before, a parsed packet returned every byte that was passed, also Ethernet padding after its own end. Two packets with the same fields were then not equal. E01-REQ-05 now also says what the payload is if the total length is 0 or otherwise too small, which was empty before. The stories of this epic keep the old wording. AD-14 in the architecture spine has the rule for all types.
- Result: 2026-12-28 — Done. The parity check reports 36 of 36 packet types, because epic-remaining-packets is done as well. CI passed on Linux and macOS as a normal user on `1d2b273`, where py-pnet was 42 to 64 times as fast as scapy. Fixes after the last story: checksums and payload sizes (#11), and headers that are cut off (#23). Random `replace` calls are now tested for every type (`tests/packets/test_replace.py`).
- Decision: 2026-12-27 — No separate epic PRD. The PRD and the architecture spine settle the behaviour.
- Decision: 2026-12-27 — No separate epic architecture. The spine leaves only the macro's syntax and its storage of caller-set fields, and the first two stories settle those in code.
- Decision: 2026-12-27 — The three stories run one after another, because they share the packet macro.
- Decision: 2026-12-27 — Omitted fields get a default. The IP version is filled in, TTL and hop limit are 64, and other optional fields are zero. Addresses, ports, the EtherType and the next protocol are required.
