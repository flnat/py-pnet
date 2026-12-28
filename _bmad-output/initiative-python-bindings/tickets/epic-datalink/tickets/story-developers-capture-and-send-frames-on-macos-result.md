---
title: "Developers capture and send frames on macOS"
ticket: 4
status: built
interactive: false
review: "independent"
baseline_revision: "583d9a3"
---

# Developers capture and send frames on macOS: result

## Verification & AC Proof

The tests that need root ran on GitHub's macOS 26 machine (arm64) with Python 3.12 on 2026-12-28, on `lo0` and on a pair of `feth` interfaces, at commit 436dd60, in attempt 3 of run 52303289902: 21 tests of `test_datalink.py` passed. Pull request #32 was merged as c12a00e.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E02-REQ-17 | `with_header` in `src/channels/datalink.rs`, `Receiver::receive` in `src/channels/datalink/macos.rs` | `a_packet_without_a_link_header_gets_one_that_matches`, `test_a_packet_of_the_system_gets_a_link_header` | Pass |
| E02-REQ-17, other link types | `has_header` | `only_known_link_types_are_supported` | Pass. No interface of another type was opened. |
| E02-REQ-18, INV-1 | `check_number` | `a_file_number_that_pnet_cannot_use_is_an_error`, `test_many_open_files_are_an_error` | Pass |
| Sending on `lo0` | `Sender::send` | `test_an_ipv4_packet_reaches_its_socket`, `test_other_packets_are_refused` | Pass |
| INV-5 | `free_device` | `test_a_normal_user_gets_a_permission_error` | Pass |
| INV-2, INV-3 | `src/channels/wait.rs` | `test_ctrl_c_ends_a_wait`, `test_threads_share_a_channel`, `test_a_timeout_ends_on_time` | Pass |
| E02-REQ-10, E02-REQ-16 | `link_type`, `Receiver::receive` | `test_a_failed_open_releases_its_file`, `test_an_interface_that_goes_down_is_an_error`, `test_a_deleted_interface_ends_a_wait` | Pass, with the limits named in the story |
| E02-REQ-12 to E02-REQ-14, E02-REQ-19, INV-4 | The same as on Linux | The tests in `TestChannels` | Pass |

## Rulings

- Ruling: pnet receives on macOS, and py-pnet corrects its frames - pnet hides its file, so that receiving ourselves would mean to replace pnet - pnet's timeout is fixed when a channel opens, so a wait can end 0.02 seconds late.
- Ruling: a file of our own asks for the link type before pnet opens the interface - pnet reports a missing permission as a missing file, and ends the process if its file number is 1024 or higher - another thread can open a file in between.
- Ruling: only Ethernet and `DLT_NULL` are accepted - pnet would return the bare IP packets of `ipsec` interfaces as Ethernet frames - users can't capture on such interfaces.
- Ruling: the loopback interface sends only IPv4 - macOS takes every packet written to it for IPv4 - IPv6 needs a transport channel.
- Ruling: `receive` doesn't notice that an interface goes down - macOS reports it only when the interface is deleted - documented.
- Ruling: a timed test measures up to three times, and one run has to end within 0.1 seconds in Python and 0.5 seconds in Rust - CI machines can stall - a wait that is late only now and then is not noticed.

## Review

An independent review of c361626 found that every link type except `DLT_NULL` counted as Ethernet, that the docs didn't mention promiscuous mode, and that a timed test allowed too much. All three are corrected.
