---
title: "Developers use GRE tunnels"
ticket: 4
status: built
interactive: false
review: "low"
baseline_revision: "abea3fdc6522e3b766b6c6fae73c824c7be36ed4"
---

# Developers use GRE tunnels: result

## Verification & AC Proof

Tests ran on macOS arm64 with Python 3.12 on 2026-12-27, in a debug build: 692 Python tests passed. 1 Python test only runs on Linux.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E04-REQ-01 | `src/packets/gre.rs` | `test_reads_and_builds_known_bytes`, `test_every_combination_matches_scapy`, `tests/test_parity.py` | Pass. 33 of 36 types bound. |
| E04-REQ-03 | `put` in `src/packets/gre.rs` | `test_every_combination_matches_scapy`, `test_a_flag_alone_adds_or_removes_the_field` | Pass |
| E04-REQ-07 | `finish` in `src/packets/gre.rs`, `Maybe` in `src/packets/build.rs` | `test_the_checksum_follows_the_payload_until_it_is_passed`, `test_an_offset_adds_a_computed_checksum_to_a_parsed_packet`, `test_a_flag_and_its_field_must_agree` | Pass |
| E04-REQ-08 | `Draft::refuse` in `src/packets/build.rs` | `test_source_routes_are_not_supported` | Pass |
| E04-REQ-11 | `docs/reference.md` | `test_reference_lists_every_public_name`, strict docs build | Pass |
| INV-1, INV-4 | `src/packets/declare.rs` | Hostile-bytes tests, `test_packets_keep_their_own_copy` | Pass for all 33 types |
| INV-6 | `src/pnet/_core.pyi` | `mypy --strict`, stub regenerated | Pass |
| INV-7 | None needed | Tests ran as a normal user | Pass on macOS. Linux is checked in CI. |

## Rulings

- Ruling: `key=None` and `sequence=None` remove the field, but `checksum=None` adds a computed checksum - `None` means "compute it" for every checksum in py-pnet - `checksum_present=False` removes it.
- Ruling: a flag that contradicts its field is an error - the flags decide where the fields are, so no packet could show both values - none known.
- Ruling: the `routing` field is excluded, and nothing after a source route can be changed - pnet documents that it does not support source routes - adding it later is compatible.
- Ruling: PPTP is not decoded, and the documentation of the class says so - pnet does not decode it either - none known.

## Review

Level: low, one inline pass. It found that a flag was ignored without an error in a packet with a source route. It now raises `PacketError`.

The coordinator's review of the pull request found that adding only an offset to a parsed packet wrote a checksum of 0. The checksum is now computed there too.
