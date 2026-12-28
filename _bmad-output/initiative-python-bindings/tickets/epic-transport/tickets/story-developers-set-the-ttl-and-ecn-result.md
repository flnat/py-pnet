---
title: "Developers set the TTL and ECN"
ticket: 2
status: built
interactive: false
review: "low"
baseline_revision: "e4ddc17"
---

# Developers set the TTL and ECN: result

## Verification & AC Proof

Tests ran on 2026-12-28 in a debug build, in pull request #26. As a normal user: on macOS arm64 with Python 3.12 on the maintainer's computer, and on GitHub's Linux and macOS machines. As root: only on GitHub's machines, with Python 3.12 and 3.15 on Linux and Python 3.12 on macOS. All root tests passed on both systems, apart from those that only run on one of them.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E03-REQ-08 | `set_ttl`, `set_ecn` in `src/channels/transport.rs` | `test_packets_carry_the_ttl_and_ecn_that_was_set_last`, `the_ttl_and_ecn_reach_every_option_of_the_socket` | Pass on Linux and macOS, over IPv4 and IPv6 |
| E03-REQ-08, multicast | `set_ttl` | `test_the_ttl_also_applies_to_multicast` | Pass on Linux. Skipped on macOS, where only the socket option is read back. |
| E03-REQ-09 | `set_option` | `a_refused_option_leaves_the_socket_open` | Pass |
| E03-REQ-10, INV-1 | `valid_ttl` | `test_an_impossible_ttl_is_a_value_error`, `test_an_impossible_ecn_is_a_value_error`, `test_packets_carry_the_ttl_and_ecn_that_was_set_last` | Pass. The old value stays. |
| INV-6 | `src/pnet/_core.pyi`, `src/pnet/_constants.py` | `mypy --strict`, stub generated again on Linux in CI | Pass |

## Rulings

- Ruling: `set_ttl` also sets the TTL for multicast - the system has a second value for it, which is 1 at first, and pnet doesn't touch it - a program that wants two values needs two channels.
- Ruling: `set_ecn` sets the DSCP bits to 0 - the socket option holds both, and nothing in py-pnet sets the DSCP of a channel - none known.
- Ruling: a TTL of 0 is refused before the system sees it - Linux refuses it, and a packet with it could not leave the computer - none known.

## Not verified

- The TTL of multicast packets that macOS sends.

## Review

Level: low, one inline pass by the author.
