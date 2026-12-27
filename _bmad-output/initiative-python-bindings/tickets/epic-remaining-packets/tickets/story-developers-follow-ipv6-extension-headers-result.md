---
title: "Developers follow IPv6 extension headers"
ticket: 2
status: built
interactive: false
review: "low"
baseline_revision: "44571e8"
---

# Developers follow IPv6 extension headers: result

## Verification & AC Proof

Tests ran on macOS arm64 with Python 3.12 on 2026-12-27, in a debug build: 537 Python tests passed. 1 Python test only runs on Linux.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E04-REQ-01 | `src/packets/ipv6_extensions.rs`, `src/pnet/packet.py` | `test_reads_and_builds_known_bytes`, `test_a_chain_of_headers_matches_scapy`, `tests/test_parity.py` | Pass. 26 of 36 types and both aliases bound. |
| E04-REQ-03 | `Draft::pad_extension` in `src/packets/build.rs` | `test_options_are_filled_up_to_whole_units`, `test_a_passed_length_wins` | Pass |
| E04-REQ-05 | `src/packets/ipv6_extensions.rs` | `test_a_chain_of_headers_matches_scapy`, `test_a_cut_off_header_has_no_payload` | Pass |
| E04-REQ-11 | `docs/reference.md` | `test_reference_lists_every_public_name`, strict docs build | Pass |
| INV-1, INV-4 | `src/packets/declare.rs` | Hostile-bytes tests, `test_packets_keep_their_own_copy` | Pass for all 26 types |
| INV-6 | `src/pnet/_core.pyi` | `mypy --strict`, stub regenerated | Pass |
| INV-7 | None needed | Tests ran as a normal user | Pass on macOS. Linux is checked in CI. |

## Rulings

- Ruling: `IPv6HopByHop` and `IPv6Destination` are the same class as `IPv6Extension` - pnet does the same, and the bytes do not tell them apart - a `repr` always says `IPv6Extension`.
- Ruling: options are filled up with zeros, which are valid Pad1 options, but routing data of a wrong size is an error - receivers would read filler in a routing header as data - none known.
- Ruling: nothing is filled up or checked if the caller passes `hdr_ext_len` - passed values win - the packet can then be malformed on purpose.
- Ruling: `routing_type` is required - type 0 is deprecated by RFC 5095, so zero is not a useful default - making it optional later is compatible.
- Ruling: the 2 reserved bits of the fragment header are `reserved2` - together with `fragment_offset` and `more_fragments` they cover pnet's combined field - none known.

## Review

Level: low, one inline pass. No defects found.
