---
title: "Developers install the alpha from PyPI"
ticket: 4
status: built
interactive: true
review: "low"
baseline_revision: "6b6506d"
---

# Developers install the alpha from PyPI: result

## Verification & AC Proof

`0.2.0a1` went to PyPI on 2026-12-27 from the tag `v0.2.0a1`, in release run 52163712972.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E01-REQ-31 | `.github/workflows/release.yml` | Release run | 4 wheels and a source package on PyPI |
| E01-REQ-32 | `scripts/test_package.sh` | Release run | All 311 tests passed against each wheel on Python 3.12 and 3.15, and against the source package on 3.12. The upload job needs all of them. The failing case was not provoked. |
| E01-REQ-33 | `.github/workflows/release.yml` | Release run | Uploaded through trusted publishing. A tag that differs from the version was not tried. |
| E01-REQ-34 | `README.md`, `tests/test_readme.py` | `test_readme_examples_run` | Pass |
| INV-6 | Unchanged | Stub check in CI | Pass |
| INV-7 | Unchanged | Package tests in the release run, as the runner's normal user | Pass on Linux and macOS |
| OKR-2 | PyPI | `pip install py-pnet` on macOS arm64, Python 3.12 and 3.15, then the README examples | Pass. The other platforms were tested before the upload, not from PyPI. |

## Rulings

- Ruling: the version is 0.2.0a1 - 0.1.0 was taken by a placeholder - none known.
- Ruling: the maintainer deleted 0.1.0 from PyPI - pip then picks the alpha without `--pre` - the number 0.1.0 can't be used again.
- Ruling: the Intel macOS wheel is tested through Rosetta - this needs one macOS runner instead of two - a fault that only shows on real Intel hardware would be missed.

## Review

Level: low, inline. No independent review has been run on this epic.
