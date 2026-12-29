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

CI ran the tests at commit 8b41d4a on 2026-12-29: on Linux with Python 3.12 and 3.15 (run 52485185828, 88 root tests passed), and on macOS arm64 with Python 3.12 (run 52485185954, 77 root tests passed). After #40 came in, all tests that need no root passed again on the maintainer's computer: 1078 Python tests and 44 Rust tests.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E05-REQ-15 | `docs/channels.md`, section "Root and permissions" | `test_the_commands_in_the_guide_give_only_the_right_to_open_channels` runs the commands with `setpriv` and `setcap` as they are in the guide | Pass on Linux: the script runs as a normal user, opens both kinds of channels and has `CAP_NET_RAW` as its only capability. After `setcap -r` it gets the error again. |
| E05-REQ-16, INV-5 | `open_error` in `src/channels/errors.rs` | `test_a_normal_user_gets_a_permission_error`, `test_opening_without_the_right_is_a_permission_error`, `test_the_help_in_the_error_exists`, `only_a_missing_right_gets_advice` | Pass on Linux and macOS. The type and the `errno` are the same as before. |
| E05-REQ-16 | `no_interface` in `src/channels/datalink.rs` | `test_an_unknown_interface_is_an_os_error` | Pass |
| E05-REQ-17, INV-1 | `wrong_type` in `src/support/errors.rs`, `name_from_text` in `src/packets/dns.rs` | `test_rejects_other_types`, `test_wrong_arguments_are_refused`, `test_an_empty_name_is_not_the_root` | Pass |
| E05-REQ-18, INV-6 | `docs/recipes.md`, `tests/test_docs.py` | `test_the_types_of_all_code_are_right` | Pass. With the old recipe it fails with its two mistakes. pyright accepts the recipe too. |
| E05-REQ-18 | The same | `tests/test_docs.py` with mypy blocked | 10 tests pass, and the test of the types is skipped |
| E05-REQ-19 | `docs/reference.md`, section "Field names" | `test_field_names_in_the_reference_exist` | Pass |
| E05-REQ-20 | `README.md`, `docs/index.md` | Read | Both name the other project |

## Rulings

- Ruling: the guide recommends `setpriv` for a single start before `setcap` on the interpreter - `setcap` gives the right to every script and to everyone who may start that Python - the command is long.
- Ruling: only errors while a channel opens get the advice - a firewall can also refuse to send, and then more rights don't help - none known.
- Ruling: for a missing interface, py-pnet writes its own text instead of the system's - macOS says "Operation not supported by device" for this number - `strerror` of the error has the new text too.
- Ruling: functions in examples may leave out their annotations - they would make the ping example harder to read - a user with `mypy --strict` has to add them.

## Findings

- `open_channel(3)` of `pnet.datalink` showed an internal name too. It is corrected in the same way.

## Not verified

- The lines about systemd and about containers. They follow the documentation of systemd, Docker and Podman.

## Review

Level: low, one inline pass by the author.
