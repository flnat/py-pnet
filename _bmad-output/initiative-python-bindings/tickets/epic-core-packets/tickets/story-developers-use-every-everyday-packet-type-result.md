---
title: "Developers use every everyday packet type"
ticket: 3
status: built
interactive: true
review: "low"
baseline_revision: "9e8940797991e9e38cce5a55120c57da979c42ab"
---

# Developers use every everyday packet type: result

## Verification & AC Proof

Tests ran on macOS arm64 on 2026-12-27: 310 Python tests and 1 Rust test passed on Python 3.12. A debug build passed the 310 tests on Python 3.15.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E01-REQ-24 | `src/packets/vlan.rs`, `arp.rs`, `ipv6.rs`, `udp.rs`, `icmp.rs`, `icmpv6.rs` | `test_reads_and_builds_known_bytes`, `test_arp_request_matches_scapy`, `test_ipv6_defaults_match_scapy` | Pass for all 10 new types |
| E01-REQ-25 | `src/packets/icmp.rs` | `test_icmp_checksum_matches_scapy` | Pass for all 5 ICMP classes |
| E01-REQ-26 | `src/packets/udp.rs`, `src/packets/icmpv6.rs` | `test_udp_checksum_matches_scapy`, `test_udp_checksum_of_zero_is_sent_as_ones`, `test_icmpv6_checksum_matches_scapy`, `test_checksum_addresses_must_have_one_version` | Pass |
| E01-REQ-27 | `parity/extract.py`, `parity/pnet.json`, `parity/status.toml`, `parity/check.py` | `tests/test_parity.py`, `python -m parity.check` | Pass. Reports 15 of 36 types bound and 21 pending. Names each gap when a status, class, field, constant or checksum helper is removed. |
| E01-REQ-28 | `parity/check.py`, `tests/packets/samples.py` | `test_names_a_class_without_a_round_trip_test`, `test_built_packets_parse_back_to_the_same_values` | Pass for all 15 types |
| INV-1 | `src/packets/build.rs` | Hostile-bytes tests for all 15 types, in release and debug builds | Pass |
| INV-4 | `src/packets/declare.rs` | `test_packets_keep_their_own_copy` | Pass for all 15 types |
| INV-6 | `src/pnet/_core.pyi` | `mypy --strict`; the stub regenerated locally | Pass. NOT VERIFIED in CI. |
| INV-7 | None needed | Tests ran as user 501 | Pass on macOS. Linux is NOT VERIFIED until CI runs. |
| OKR-1 | `parity/` | `python -m parity.check` | 15 of 36 types; every gap has an owner |
| OKR-3 | Unchanged | `python benchmarks/parse_speed.py` | 48.6x scapy on an idle machine |

Four planted bugs each failed a test: a UDP checksum of zero, a missing ICMP type, a missing IPv6 length and a wrong ARP address length.

## Rulings

- Ruling: a UDP checksum that comes out as zero is sent as `0xFFFF` - RFC 768 reserves zero for "no checksum", and pnet's helper does not handle it - none known.
- Ruling: the ARP operation and the type of generic `ICMP` and `ICMPv6` messages are required - zero is not a useful default - making them optional later is compatible.
- Ruling: `ICMPv6.with_checksum` rejects IPv4 addresses with `PacketError` - ICMPv6 only runs over IPv6 - none known.
- Ruling: the ARP `payload` field is excluded - pnet always returns it empty - adding it later is compatible.
- Ruling: constant names are upper case with underscores, and pnet's misspelled `FragmentReasembly...` is corrected - the inventory notes the original - renaming later breaks users.
- Ruling: `parity/pnet.json` replaces the hand-copied `tests/packets/pnet_constants.json`, and the parity test replaces `test_constants.py` - the extracted list held the same constants - none known.

## Review

Level: low, two inline passes. The default medium level needs a separate reviewer agent, which the maintainer has not asked for. No defects were found in the final pass, and no findings were rejected.
