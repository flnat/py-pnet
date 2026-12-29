---
title: "Developers install the beta and know what 1.0 promises"
ticket: 6
status: done
interactive: true
review: "low"
baseline_revision: "ee03e11"
---

# Developers install the beta and know what 1.0 promises: result

## Verification & AC Proof

The page and the configuration came with pull request #46. The checks of the page, the configuration and the word "alpha" ran before its merge. The others ran after the release pull request #44 was merged. All times are of 2026-12-29 and in UTC.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E05-REQ-23 | `docs/versions.md`, linked from `README.md`, `docs/index.md`, `SECURITY.md` and the menu | Strict build of the documentation, `tests/test_docs.py`, five decisions by the maintainer | Pass. The page says what only a new major version changes, what every version can change, and which versions of Python, systems and versions of py-pnet are supported for how long. |
| E05-REQ-25 | `release-please-config.json`, `Release-As` in the text of #46 | The code of release-please 17.13.1 with the real commits and pull request texts since 0.2.0-alpha.4, without GitHub | The next version is 1.0.0-beta.1, in `pyproject.toml`, `Cargo.toml`, `Cargo.lock` and `uv.lock`. A later fix gives 1.0.0-beta.2. |
| E05-REQ-25 | `README.md`, `docs/index.md`, `SECURITY.md`, the classifier in `pyproject.toml` | Search for "alpha" | Outside the changelog and the plan, only the version numbers have it. release-please changes them in its own pull request. |
| E05-REQ-24, OKR-2 | `.github/workflows/release.yml`, unchanged | Release run 52568711080 for the commit a1a09cf | Pass. It built 4 wheels and a source package, and installed each of them into a fresh environment. All tests passed there: the wheels with Python 3.12 and 3.15, and a build from the source package with 3.12. |
| E05-REQ-24 | The same | Attempts 1 to 3 of that run, in which the macOS job got no machine | Nothing was uploaded. The job `publish` ran only in attempt 4, after the macOS job had passed. |
| E05-REQ-25 | The beta on PyPI | The page and the files of 1.0.0b1 on PyPI | 4 wheels and the source package, uploaded at 18:34. The page says "Beta" and links to the promise. It doesn't have the word "alpha". |
| E05-REQ-25 | The beta on PyPI | `pip install --pre py-pnet` on a Mac with arm64, in new environments with Python 3.12.16 and 3.15.2 and without Rust in the `PATH` | Pass. pip installed the wheel of 1.0.0b1. The tests of the tag then passed against it, 1499 with each Python. |
| E05-REQ-25 | The beta on PyPI | `pip download --pre --only-binary=:all:` for each of the four platforms | pip chose the matching wheel each time |
| INV-6 | Unchanged | Stub check in CI | Pass |

## Rulings

- Ruling: the beta names its version once with `Release-As` - the setting `beta` alone would give 0.2.0-alpha.5 - none, because the line applies to one commit only.
- Ruling: the page names `pip install --prefer-binary` for older systems - without it, pip takes the newest source package and fails without Rust - none.
- Ruling: the page says "built for" and not "works from" for the oldest systems - nothing tests them - a fault there would be found by a user.

## Not verified

- An installation from PyPI on Linux. There, pip only downloaded the right wheels. The release run installed and tested the same wheels before the upload.
- An installation from PyPI on a computer that has no Rust at all. Rust was only missing from the `PATH`.

## Review

Level: low, one inline pass by the author. An independent reviewer then read the pull request twice. The first review found two wrong sentences, one about pip on older systems and one about new versions of Python. Both are corrected.
