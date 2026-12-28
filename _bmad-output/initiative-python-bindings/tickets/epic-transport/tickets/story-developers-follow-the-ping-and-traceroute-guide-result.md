---
title: "Developers follow the ping and traceroute guide"
ticket: 4
status: built
interactive: false
review: "low"
baseline_revision: "42471b9"
---

# Developers follow the ping and traceroute guide: result

## Verification & AC Proof

Tests ran on 2026-12-28 in a debug build, in pull request #28. As root: only on GitHub's machines, with Python 3.12 and 3.15 on Linux and Python 3.12 on macOS. All root tests passed on both systems, apart from those that only run on one of them.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E03-REQ-15, ping | `docs/channels.md` | `test_code_in_the_channel_guide_prints_what_it_says` | Pass on Linux and macOS |
| E03-REQ-15, traceroute | `examples/traceroute.py` | `test_traceroute_reaches_this_computer_at_once` | Pass on Linux and macOS |
| E03-REQ-15, traceroute | `examples/traceroute.py`, `docs/examples.md` | `test_traceroute_shows_the_router_and_the_host_as_in_the_docs` | Pass on Linux. Skipped on macOS, which has no networks of its own for a test. |
| E03-REQ-15, TCP and UDP | `docs/channels.md`, section Limits | `test_only_linux_delivers_tcp_and_udp` | Pass. Linux delivers both, macOS neither. |
| INV-5 | `docs/channels.md` | `test_opening_without_the_right_is_a_permission_error` | Pass |
| INV-6 | `examples/traceroute.py` | `mypy --strict` | Pass |

## Rulings

- Ruling: the traceroute script knows only IPv4 - the guide needs one example that is easy to follow - an IPv6 route needs a script of its own.
- Ruling: the ping script without root stays - most users need no more - none known.

## Not verified

- The traceroute over the internet.

## Review

Level: low, one inline pass by the author.
