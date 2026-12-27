---
title: "Developers read a captured TCP frame"
ticket: 1
status: built
interactive: true
review: "low"
baseline_revision: "5e385d5754e2245b88fb9816c402f06acca74141"
---

# Developers read a captured TCP frame: result

## Verification & AC Proof

Tests ran on macOS arm64 on 2026-12-27: 48 Python tests and 1 Rust test passed. An earlier wheel of this change also passed its 44 tests in clean Python 3.12 and 3.15 environments.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E01-REQ-01 | `src/packets/declare.rs` | `test_reads_every_*_field` | Pass |
| E01-REQ-02 | `src/packets/ethernet.rs`, `ipv4.rs`, `tcp.rs` | `test_reads_every_*_field`, `test_reads_*_options*`, `test_agrees_with_scapy` | Pass |
| E01-REQ-03 | `src/packets/declare.rs` | `test_rejects_every_truncated_header` | Pass for every short length of all 5 types |
| E01-REQ-04 | `src/support/guard.rs`, `src/packets/declare.rs` | `cargo test`; a planted panic in the TTL getter | Pass. The planted panic gave `PacketError` and no message on stderr. |
| E01-REQ-05 | `src/packets/ipv4.rs` | `test_ipv4_payload_excludes_ethernet_padding` | Pass |
| E01-REQ-06 | `src/packets/declare.rs` | `test_hostile_bytes_give_a_value_or_packet_error`, `test_accepts_any_byte_buffer` | Pass |
| E01-REQ-07 | `src/py_pnet/_constants.py` | `test_has_every_pnet_constant` | Pass for all 6 constant groups |
| E01-REQ-08 | `benchmarks/parse_speed.py` | `python benchmarks/parse_speed.py` | 49.4× scapy |
| E01-REQ-09 | `benchmarks/parse_speed.py` | The benchmark with its floor raised to 1000× | Exit code 1 |
| E01-REQ-10 | `.github/workflows/ci.yml` | The same stub comparison, run locally | A renamed field was detected. NOT VERIFIED in CI. |
| E01-REQ-11 | `.github/workflows/ci.yml` | None | NOT VERIFIED: the workflow has not run. Linux passed a compile check only. |
| INV-1 | `src/support/guard.rs` | Hostile-bytes tests in release and debug builds | Pass |
| INV-4 | `src/packets/declare.rs` | `test_keeps_its_own_copy` | Pass |
| INV-6 | `src/py_pnet/_core.pyi` | `mypy --strict` | Pass |
| INV-7 | — | Tests ran as user 501 | Pass on macOS |
| OKR-3 | `benchmarks/parse_speed.py` | As E01-REQ-08 | Good band (20×) reached; Excellent (50×) just missed |

## Rulings

- Ruling: the IPv4 option field `class` is named `class_` - `class` is a Python keyword - renaming later breaks users.
- Ruling: `overflow-checks` covers the whole release build, not only `pnet_packet` - simpler, and the speed target holds - a small speed cost.
- Ruling: buffers whose items are not bytes raise `TypeError` - the architecture names it for wrong types - none known.

## Review

Level: low, two inline passes. The default medium level needs a separate reviewer agent, which the maintainer has not asked for.

Fixed: `BufferError` escaped for arrays of wider items; the source package contained BMad and planning files; the CI cache was restored before Rust was installed. No findings were rejected.
