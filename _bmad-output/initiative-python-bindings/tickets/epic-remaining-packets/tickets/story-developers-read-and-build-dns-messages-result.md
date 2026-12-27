---
title: "Developers read and build DNS messages"
ticket: 5
status: built
interactive: false
review: "medium"
baseline_revision: "33d808cefd074dbf8ef1c4a3793c9a40ab26edc4"
---

# Developers read and build DNS messages: result

## Verification & AC Proof

Tests ran on macOS arm64 with Python 3.12 on 2026-12-27, in a debug build: 804 Python tests passed. 1 Python test only runs on Linux.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E04-REQ-01 | `src/packets/dns.rs`, `src/pnet/_constants.py` | `test_reads_and_builds_every_field`, `tests/test_parity.py` | Pass. 36 of 36 types bound. |
| E04-REQ-03 | `put_section` and `finish` in `src/packets/dns.rs` | `test_the_counts_follow_the_sections`, `test_replacing_a_section_keeps_the_others` | Pass |
| E04-REQ-09 | `find_section`, `read_section` and `read_name` in `src/packets/dns.rs` | `test_reads_messages_that_pnet_gets_wrong`, `test_random_messages_match_scapy` | Pass for all samples and for 300 random messages, each with and without compression |
| E04-REQ-09, hostile messages | `read_name` in `src/packets/dns.rs` | `test_malformed_names_are_errors`, `test_the_number_of_jumps_is_limited`, `test_damaged_messages_give_a_value_or_packet_error` | Pass |
| E04-REQ-10 | `opcode` and `rcode` in `src/packets/dns.rs` | The NOTIFY and NOTAUTH cases of `test_reads_messages_that_pnet_gets_wrong` | Pass |
| E04-REQ-11 | `docs/reference.md` | `test_reference_lists_every_public_name`, strict docs build | Pass |
| INV-1, INV-4 | `src/packets/declare.rs` | Hostile-bytes tests, `test_packets_keep_their_own_copy` | Pass for all 36 types |
| INV-6 | `src/pnet/_core.pyi` | `mypy --strict`, stub regenerated | Pass |
| INV-7 | None needed | Tests ran as a normal user | Pass on macOS. Linux is checked in CI. |

Checked once by hand, not part of the test suite:

- 4,000 random messages from dnspython, 3,703 of them compressed, with 16 record types. Every record matched. One differed in upper and lower case, because dnspython pointed to an equal name with another spelling.
- About 525,000 damaged messages: values or `PacketError`, no other exception, at most 0.6 ms for all fields and five changes.
- The slowest message found, 64 KiB with 127 jumps for each name, took 34 ms to read.

## Rulings

- Ruling: names are `str`, written as in zone files - pnet has only a number for the pointer - bytes that are not UTF-8 become `\` and 3 digits, so every name can be written back.
- Ruling: records from a message have every name written out, also in `data` - a pointer means nothing outside its message - `data_len` is the size after that, not the one in the message.
- Ruling: building does not compress names, and replacing a section writes out the names of all sections - pointers could go to names that move - messages get larger; compression can be added later.
- Ruling: a section that is cut off or has a malformed name raises `PacketError` as a whole - some of the records would look like all of them - the header stays readable.
- Ruling: a pointer has to go back - that is what RFC 1035 allows, and no name can form a loop - none known.
- Ruling: `DNSOpcode` and `DNSRetcode` have only pnet's members - parity - other codes are plain numbers.
- Ruling: `data` stays bytes for every record type - pnet does the same - a helper for the name in a `CNAME` or `MX` record would be a later addition.

## Review

Level: medium, inline. It found that the name in the data of NAPTR records was not written out, although RFC 3597 lists that type. Such a record would have kept a pointer without a meaning. It is fixed and has a test.
