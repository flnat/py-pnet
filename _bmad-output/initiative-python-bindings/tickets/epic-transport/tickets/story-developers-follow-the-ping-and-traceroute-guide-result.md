---
title: "Developers follow the ping and traceroute guide"
ticket: 4
status: done
interactive: false
review: "low"
baseline_revision: "583d9a3"
---

# Developers follow the ping and traceroute guide: result

## Verification & AC Proof

Tests ran on 2026-12-28 in a debug build, in pull request #28. Root tests run only on GitHub's machines, with Python 3.12 and 3.15 on Linux and Python 3.12 on macOS.

The results are from df7f5ef, the last commit of the pull request. All root tests passed there on both systems, apart from those that only run on one of them: 66 on Linux and 46 on macOS.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E03-REQ-15, ping | `docs/channels.md` | `test_code_in_the_channel_guide_prints_what_it_says` | Pass as root on Linux and macOS |
| E03-REQ-15, traceroute | `examples/traceroute.py` | `test_traceroute_reaches_this_computer_at_once` | Pass as root on Linux and macOS |
| E03-REQ-15, traceroute | `examples/traceroute.py`, `docs/examples.md` | `test_traceroute_shows_the_router_and_the_host_as_in_the_docs` | Pass as root on Linux. Skipped on macOS, which has no networks of its own for a test. |
| E03-REQ-15, a router without a way | `examples/traceroute.py` | `test_traceroute_marks_a_router_that_knows_no_way_to_the_host` | Pass as root on Linux. Skipped on macOS. |
| E03-REQ-15, other packets | `read_error`, `answer` in `examples/traceroute.py` | `test_traceroute_skips_packets_that_are_malformed_or_for_other_programs`, `test_traceroute_stops_waiting_while_other_packets_arrive` | Pass as a normal user, on GitHub's Linux machines and on macOS on the maintainer's computer |
| E03-REQ-15, MTU | `docs/channels.md`, section "Send your own IPv4 header" | `test_linux_splits_no_whole_packet` | Pass as root on Linux. Skipped on macOS. |
| E03-REQ-15, echo requests | `docs/channels.md`, section Limits | `test_only_linux_delivers_echo_requests` | Pass as root. Linux delivers the request and the reply, macOS only the reply. |
| E03-REQ-15, TCP and UDP | `docs/channels.md`, section Limits | `test_only_linux_delivers_tcp_and_udp` | Pass as root. Linux delivers both, macOS neither. |
| INV-5 | `docs/channels.md` | `test_opening_without_the_right_is_a_permission_error` | Pass |
| INV-6 | `examples/traceroute.py` | `mypy --strict` | Pass |

## Rulings

- Ruling: the traceroute script knows only IPv4 - the guide needs one example that is easy to follow - an IPv6 route needs a script of its own.
- Ruling: the ping script without root stays - most users need no more - none known.

## Findings

- Linux removes a deleted network namespace later, in the background. Until then its network cables still exist. The second test with a router therefore failed in one of four jobs with "File exists". The fixture now deletes its cable first. After that, 16 jobs in a row passed.

## Not verified

- The traceroute over the internet.
- What macOS does with a whole packet that is larger than the MTU. The guide only describes Linux.
- Whether macOS delivers ICMPv6 echo requests. The guide only speaks of IPv4.

## Review

Level: low, one inline pass by the author. An independent reviewer then read the pull request and found that:

- the script took every "destination unreachable" for the host, and ended with an error on malformed packets
- other packets could extend the wait of the ping without a limit
- the ping and the script could take answers for other programs for their own
- the guide didn't say what the system does with the route, the checksum and the size of a whole packet, and that macOS keeps echo requests to itself
- `sudo python` can start another Python than the one of the virtual environment

All of it is corrected.
