---
title: "Developers build and edit a TCP frame"
ticket: 2
status: built
interactive: true
review: "low"
baseline_revision: "5f8c862f552bf248c737cffe82d2976286f12565"
---

# Developers build and edit a TCP frame: result

## Verification & AC Proof

Tests ran on macOS arm64 on 2026-12-27: 143 Python tests and 1 Rust test passed on Python 3.12. Before the last fix (`with_checksum` on oversized segments), a debug build passed its 142 tests on Python 3.15.

All tests below are in `tests/packets/test_build.py`.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E01-REQ-12 | `src/packets/declare.rs`, `src/packets/build.rs` | `test_builds_the_hand_assembled_frame`, `test_built_packets_parse_back_to_the_same_values` | Pass for all 5 types |
| E01-REQ-13 | `src/packets/ipv4.rs`, `src/packets/tcp.rs`, `finish_option` in `src/packets/build.rs` | `test_a_thousand_random_frames_match_scapy` | Pass, equal byte for byte |
| E01-REQ-14 | `src/packets/ipv4.rs` | `test_a_thousand_random_frames_match_scapy` | Pass |
| E01-REQ-15 | `src/packets/tcp.rs` | `test_a_thousand_random_frames_match_scapy`, `test_tcp_checksum_over_ipv6_matches_scapy` | Pass |
| E01-REQ-16 | `src/packets/build.rs` | `test_passed_lengths_and_checksums_are_kept` | Pass |
| E01-REQ-17 | `src/packets/build.rs` | `test_numbers_must_fit_their_field`, `test_values_that_do_not_fit_name_the_field`, `test_a_segment_too_large_for_ip_gets_no_checksum` | Pass for all 27 number fields |
| E01-REQ-18 | `src/packets/build.rs` | `test_wrong_types_and_names_are_type_errors` | Pass for every field |
| E01-REQ-19 | `src/packets/declare.rs` | `test_replace_recomputes_what_was_never_passed` | Pass |
| E01-REQ-20 | `src/packets/build.rs` | `test_replace_on_a_parsed_packet_changes_only_the_named_field`, `test_replace_without_changes_keeps_hostile_bytes` | Pass. 262,496 edits of random packets changed nothing else. |
| E01-REQ-21 | `src/packets/build.rs` | `test_replace_recomputes_what_was_never_passed`, `test_replace_keeps_what_was_passed` | Pass |
| E01-REQ-22 | `src/packets/declare.rs` | `test_packets_are_immutable` | Pass |
| E01-REQ-23 | `src/packets/declare.rs` | `test_equal_bytes_make_equal_packets` | Pass |
| E01-REQ-29 | `src/packets/tcp.rs` | `test_replace_after_with_checksum_uses_the_same_addresses` | Pass |
| E01-REQ-30 | `src/packets/build.rs` | `test_replace_after_with_checksum_uses_the_same_addresses` | Pass |
| INV-1 | `src/packets/build.rs` | Hostile-bytes tests in release and debug builds | Pass |
| INV-4 | `src/packets/build.rs` | `test_keeps_its_own_copy_of_the_payload` | Pass |
| INV-6 | `src/pnet/_core.pyi` | `mypy --strict` | Pass. The stub comparison in CI is NOT VERIFIED. |
| INV-7 | None needed | Tests ran as user 501 | Pass on macOS. Linux is NOT VERIFIED until CI runs. |

Five planted bugs each failed a test: lost checksum addresses, a passed value recomputed, a lost trailer, wrong option boundaries, and a built packet treated as parsed.

## Rulings

- Ruling: options are padded with zeros to 4 bytes - header lengths count 4-byte units, and scapy does the same - the padding reads back as end-of-list options.
- Ruling: `None` for a length or checksum means "compute it", in builders and in `replace` - otherwise a parsed packet could not get a new checksum - none known.
- Ruling: `replace` remembers the real boundaries of a built packet - a deliberately wrong length must not move bytes between options and payload - none known.
- Ruling: payloads also accept any object with `__bytes__`, such as a scapy packet - simpler than a list of packet classes - narrowing it later breaks users.
- Ruling: text that is not an address raises `PacketError`, not `TypeError` - the type is right and the value is not - none known.
- Ruling: a 1-byte option with a length or data raises `PacketError` - the format has no place for them - none known.

## Review

Level: low, two inline passes. The default medium level needs a separate reviewer agent, which the maintainer has not asked for.

Fixed: `with_checksum` accepted segments that no IP packet can carry. The IPv4 checksum in the test frame of story 1 was wrong (`1e4c`, correct `9122`); parsing was not affected. No findings were rejected.
