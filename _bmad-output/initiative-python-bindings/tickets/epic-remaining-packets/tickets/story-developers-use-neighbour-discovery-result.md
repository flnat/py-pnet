---
title: "Developers use neighbour discovery"
ticket: 3
status: built
interactive: false
review: "low"
baseline_revision: "d2acd5c"
---

# Developers use neighbour discovery: result

## Verification & AC Proof

Tests ran on macOS arm64 with Python 3.12 on 2026-12-27, in a debug build: 636 Python tests passed. 1 Python test only runs on Linux.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E04-REQ-01 | `src/packets/ndp.rs`, `src/pnet/_constants.py` | `test_reads_and_builds_known_bytes`, `test_messages_with_options_match_scapy`, `tests/test_parity.py` | Pass. 32 of 36 types bound. |
| E04-REQ-03 | `NDPOption` in `src/packets/ndp.rs` | `test_an_option_is_filled_up_to_whole_units` | Pass |
| E04-REQ-04 | `finish` in `src/packets/icmpv6.rs` | `test_messages_with_options_match_scapy` | Pass for all 5 messages |
| E04-REQ-06 | `options` in `src/packets/ndp.rs`, `HeaderOption` in `src/packets/build.rs` | `test_reads_and_builds_options_of_every_size`, `test_an_option_without_a_length_is_malformed` | Pass for 8 to 2,040 bytes |
| E04-REQ-11 | `docs/reference.md` | `test_reference_lists_every_public_name`, strict docs build | Pass |
| INV-1, INV-4 | `src/packets/declare.rs` | Hostile-bytes tests, `test_packets_keep_their_own_copy` | Pass for all 32 types |
| INV-6 | `src/pnet/_core.pyi` | `mypy --strict`, stub regenerated | Pass |
| INV-7 | None needed | Tests ran as a normal user | Pass on macOS. Linux is checked in CI. |

## Rulings

- Ruling: reading `options` raises `PacketError` if an option has the length 0 - RFC 4861 wants such a message to be dropped, and pnet returns wrong options - none known.
- Ruling: an option that is cut off keeps the bytes that are there - TCP and IPv4 options do the same - none known.
- Ruling: the `payload` field of the messages is excluded - pnet always returns it empty, because the options fill the rest - adding it later is compatible.
- Ruling: the names follow pnet's American spelling, such as `ICMPv6NeighborSolicit` - users who know pnet or the RFC find them - none known.

## Review

Level: low, one inline pass. No defects found.
