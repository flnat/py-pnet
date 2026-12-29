---
title: "Developers get the right to open channels and understand errors"
ticket: 4
status: built
interactive: false
review: "low"
baseline_revision: "e2f98f5"
---

# Developers get the right to open channels and understand errors: result

## Verification & AC Proof

The checks of pull request #42 run these tests, also as root: on Linux with Python 3.12 and 3.15, and on macOS arm64 with Python 3.12. On the maintainer's computer, 1130 Python tests and 44 Rust tests passed without root.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E05-REQ-15 | `docs/channels.md`, section "Root and permissions" | `test_the_commands_in_the_guide_give_only_the_right_to_open_channels` runs the commands with `setpriv` and `setcap` as they are in the guide | The script runs as a normal user with this user's groups, opens both kinds of channels and has `CAP_NET_RAW` as its only capability. A program that it starts keeps the capability with `setpriv`, and doesn't get it with `setcap`. After `setcap -r` the script gets the error again. `setcap` refuses the link in a normal environment. |
| E05-REQ-16, INV-5 | `open_error` in `src/channels/errors.rs` | `test_a_normal_user_gets_a_permission_error`, `test_opening_without_the_right_is_a_permission_error`, `only_a_missing_right_gets_advice` | The type and the `errno` are the same as before. The text names the right for this system, and links to the address in `zensical.toml`. |
| E05-REQ-16 | `no_interface` in `src/channels/datalink.rs` | `test_an_unknown_interface_is_an_os_error` | Pass |
| E05-REQ-17, INV-1 | `wrong_type` and `explain` in `src/support/errors.rs`, `ItemsInput` in `src/packets/build.rs`, `name_from_text` in `src/packets/dns.rs` | `test_errors_show_no_names_from_rust` for every field of all packet types, `test_errors_name_the_items_of_a_sequence`, `test_rejects_other_types`, `test_wrong_arguments_are_refused`, `test_an_empty_name_is_not_the_root` | Pass. The first one fails without the change in `ItemsInput`. |
| E05-REQ-18, INV-6 | `docs/recipes.md`, `tests/test_docs.py` | `test_the_types_of_all_code_are_right` | Pass. With the old recipe it fails with its two mistakes. pyright accepts the recipe too. |
| E05-REQ-18 | The same | `tests/test_docs.py` with mypy blocked | 10 tests pass, and the test of the types is skipped |
| E05-REQ-19 | `docs/reference.md`, section "Field names" | `test_field_names_in_the_reference_exist` | Pass |
| E05-REQ-20 | `README.md`, `docs/index.md` | Read | Both name the other project |

## Rulings

- Ruling: the guide recommends `setpriv` for a single start before `setcap` on the interpreter - `setcap` gives the right to every script and to everyone who may start that Python - the command is long.
- Ruling: only errors while a channel opens get the advice - a firewall can also refuse to send, and then more rights don't help - none known.
- Ruling: for a missing interface, py-pnet writes its own text instead of the system's - macOS says "Operation not supported by device" for this number - `strerror` of the error has the new text too.
- Ruling: functions in examples may leave out their annotations, and examples may use a name again for another type - both keep the examples short - a user with `mypy --strict` has to add the annotations and use `--allow-redefinition`.
- Ruling: on Linux, `EACCES` gets no advice - a missing capability is always `EPERM` there, and `EACCES` comes from a security module such as SELinux - none known.
- Ruling: only errors about a wrong type get a new text, with the original as their cause - any other error, such as `KeyboardInterrupt`, comes from the object itself - none known.

## Findings

- `open_channel(3)` of `pnet.datalink` showed an internal name too. It is corrected in the same way.
- Text with half of a character, such as `"\ud800"`, was a `TypeError` for a MAC address and an interface. Now it is a `ValueError`, as for IP addresses.

## Not verified

- The lines about systemd and about containers. They follow the documentation of systemd, Docker and Podman, and the source of containerd.
- The sentence about Wireshark's helper ChmodBPF. It follows the source of Wireshark, and the guide says that it is not tested.

## Review

Level: low, one inline pass by the author. An independent reviewer then checked the pull request. The safer commands for `setcap`, the last Rust name in an error and the complete table of field names come from that review.
