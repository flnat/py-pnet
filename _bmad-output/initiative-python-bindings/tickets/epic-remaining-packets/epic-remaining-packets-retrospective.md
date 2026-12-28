---
epic: epic-remaining-packets
date: 2026-12-27
verdict: accepted
criteria: declared
headless: true
---

# Retrospective: Cover the remaining packet types

## Epic summary

All five stories are built, reviewed and merged.

| Story | Pull request | Types bound afterwards |
|---|---|---|
| S1 Captures, tunnels and DHCP | #14 | 23 of 36 |
| S2 IPv6 extension headers | #16 | 26 of 36 |
| S3 Neighbour discovery | #17 | 32 of 36 |
| S4 GRE | #18 | 33 of 36 |
| S5 DNS | #21 | 36 of 36 |
| Fix found in review | #23 | 36 of 36 |

**Result against "Done when":**

- **36 of 36 types:** `python -m parity.check` reports all of them bound and none pending.
- **Round trip and random bytes for each type:** the shared tests in `tests/packets/test_build.py` and `tests/packets/test_parse.py` run over every class. The parity test fails for a type without them.
- **Systems:** CI passed on `1d2b273`, which contains all 36 types, on Linux and macOS with Python 3.12 and 3.15. The macOS run of the later fix #23 was not finished when this was written.

Not verified: release wheels with S4, S5 and the fix, and traffic from a real network.

**Sources:** the five result files, the review messages of the coordinator on #18 and #21, the pull requests, and the CI runs on `main`.

## What was learned

- **Asking pnet first paid off.** Sending valid scapy packets through pnet alone, before the stories were written, showed that pnet misreads most DNS answers. The maintainer could decide on that before any code existed (`pnet-findings.md`).
- **Known samples do not test editing.** Both defects that the coordinator found were in `replace` on parsed packets, and both gave wrong data without an error: a GRE checksum of 0 (#18), and a new payload that was read as header (#23). The second one was already in the packets of epic-core-packets. The tests at that time compared samples and random bytes, but made no random changes.
- **A defect in the shared builder is in every type.** The report named 5 types. A test over all classes showed 8 (`tests/packets/test_cut_off.py`).
- **A second reference finds what the first one misses.** Reading RFC 3597 again showed that NAPTR was missing, although every comparison with scapy passed (result of S5).

## Environment improvements

In order of value:

1. **Test random changes in the suite.** Add a property test that applies random `replace` calls to parsed and damaged packets of every type. It checks that a new payload is read back or refused. The scripts for this ran only by hand (#18, #23).
2. **Let the macOS run on `main` finish.** `cancel-in-progress` in `ci.yml` cancels it at the next merge. Of the five merges of stories, four lost one of their two macOS jobs that way (runs of `44571e8`, `d2acd5c`, `abea3fd`, `33d808c`). Cancel only on pull requests.
3. **One command for all local checks.** Every story ran the steps of `ci.yml` by hand, with a command written anew each time. A script that runs them in parallel would replace that, with a line in `CONTRIBUTING.md`.
4. **Review changes to the shared builder at medium depth.** S4 changed `src/packets/build.rs` and was reviewed at low depth. The coordinator then found the wrong checksum.

## Optional code follow-ups

- A helper that reads the name inside the data of a `CNAME` or `MX` record.
- Compression of names when building a DNS message.

## Verdict

Accepted. Both criteria are met, and no ticket is open.

## Assumptions

- The four improvements needed a decision, because they change CI, the tests and the way of working. The maintainer agreed on 2026-12-28. The first is applied in #30 and the second in #29.
- epic-core-packets has no retrospective. It was not part of this run. #30 marks it as done.
