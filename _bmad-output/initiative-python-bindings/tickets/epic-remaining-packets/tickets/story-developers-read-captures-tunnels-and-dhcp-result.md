---
title: "Developers read captures, tunnels and DHCP"
ticket: 1
status: built
interactive: false
review: "low"
baseline_revision: "8c7b5a081ec6ab7ff4d5b9c023c0958fe7255d01"
---

# Developers read captures, tunnels and DHCP: result

## Verification & AC Proof

Tests ran on macOS arm64 with Python 3.12 on 2026-12-27, in a debug build: 479 Python tests and 2 Rust tests passed. 1 Python test only runs on Linux.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E04-REQ-01 | `src/packets/dhcp.rs`, `flowcontrol.rs`, `icmpv6.rs`, `sll.rs`, `usbpcap.rs`, `vxlan.rs` | `test_reads_and_builds_known_bytes`, `test_defaults_match_scapy`, `tests/test_parity.py` | Pass. 23 of 36 types bound. scapy has no flow control class in its layers, so that type is only checked against bytes worked out by hand. |
| E04-REQ-02 | `Build::header_size` in `src/packets/build.rs` | `test_rejects_every_truncated_header` | Pass for every size below the header, and every field of the shortest header can be read |
| E04-REQ-03 | `src/packets/sll.rs`, `usbpcap.rs`, `dhcp.rs` | `test_cooked_captures_count_the_bytes_of_the_address`, `test_usbpcap_lengths_follow_the_parts` | Pass |
| E04-REQ-04 | `src/packets/icmpv6.rs` | `test_icmpv6_echo_checksum_matches_scapy` | Pass |
| E04-REQ-11 | `docs/reference.md` | `test_reference_lists_every_public_name`, strict docs build | Pass |
| INV-1 | `tests/packets/test_parse.py` | Hostile-bytes tests, now also with more than 236 bytes | Pass for all 23 types |
| INV-4 | `src/packets/declare.rs` | `test_packets_keep_their_own_copy` | Pass for all 23 types |
| INV-6 | `src/pnet/_core.pyi` | `mypy --strict`, stub regenerated | Pass |
| INV-7 | None needed | Tests ran as a normal user | Pass on macOS. Linux is checked in CI. |

## Rulings

- Ruling: `link_layer_address` of `SLL` and `SLL2` leaves out the bytes that only fill up the field - it then equals what the builder was given - `bytes(packet)` still has them.
- Ruling: `sname` and `file` of `DHCP` keep their zeros - a server may put options there, so no byte is surely filler - none known.
- Ruling: `USBPcap.payload` raises `PacketError` if `header_length` is below 27 - pnet returns bytes of the header itself - none known.
- Ruling: `function`, `bus`, `device`, `endpoint` and `transfer` of `USBPcap` are required, as zero has a meaning for each - making them optional later is compatible.

## Review

Level: low, one inline pass. It removed a builder hook that turned out to be unnecessary.
