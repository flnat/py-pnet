---
title: "Developers follow the channel documentation"
ticket: 6
status: built
interactive: false
review: "independent"
baseline_revision: "851183d"
---

# Developers follow the channel documentation: result

## Verification & AC Proof

The examples that open a channel run only as root on GitHub's machines. For four of them, the first run is the one of the pull request: "CI" runs them on Linux and "Channels on macOS" on macOS. Before that, on the maintainer's Mac, their tests passed with a stand-in for the channels, and failed when the stand-in was broken on purpose.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E02-REQ-25, interfaces | `docs/recipes.md`, "List network interfaces" | `test_code_on_page_prints_what_it_says` | Pass |
| E02-REQ-25, capture | `docs/recipes.md`, "Capture and send frames" | `test_ipv4_packets_are_printed_until_ctrl_c` | See the checks of the pull request |
| E02-REQ-25, send | The second example there, which is new | `test_a_sent_packet_is_captured` | See the checks of the pull request |
| E02-REQ-25, one protocol | `docs/recipes.md`, "Tune a capture on Linux" | `test_ipv4_packets_are_printed_until_ctrl_c` | See the checks of the pull request |
| E02-REQ-25, fanout | The same section | `test_processes_share_connections` | See the checks of the pull request |
| E02-REQ-25, without root | The same section | `test_the_example_without_root_gives_up_every_right` | Pass on Linux in story S5 |
| INV-5 | The sentence about root | `test_a_normal_user_gets_a_permission_error` | Pass |

The table of differences between Linux and macOS has these tests in `test_datalink.py`:

| Difference | Test |
|---|---|
| Frames of other programs on the loopback interface | `test_the_longest_frame_arrives_whole`, `test_a_packet_of_the_system_gets_a_link_header` |
| Frames that the channel sent itself | `test_only_macos_shows_a_channel_its_own_frames`, `test_the_longest_frame_arrives_whole` |
| Frames for other computers | `test_promiscuous_mode_is_on_until_the_channel_closes` for Linux, none for macOS |
| Sending on the loopback interface | `test_the_longest_frame_arrives_whole`, `test_other_packets_are_refused` |
| The interface goes down | `test_an_interface_that_goes_down_is_an_error`. It doesn't check that `receive` keeps waiting on macOS. |
| End of a timeout | `test_a_timeout_ends_on_time`, which allows 0.1 seconds on both systems |

## Rulings

- Ruling: the examples stay in the recipes - they are short, and the recipes already name the differences - none known.
- Ruling: one new example sends a frame and captures it - the page only had a sentence about `send`, and the epic needs such a script for the package from PyPI - none known.

## Review

An independent review of 232d05e found no wrong example. It found that:

- the fanout test also passed if one process got all connections
- the test of the capture example could stop at a packet of the system
- the new example failed on a computer with two loopback interfaces, and the page didn't say that its timeout counts for each frame
- the check with the package from PyPI would have installed it into the wrong environment

All of it is corrected.
