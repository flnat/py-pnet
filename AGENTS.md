<!-- Verified 2026-12-28 against 06c3e91. -->

# py-pnet

Python bindings for the Rust library pnet 0.35, built with PyO3 and maturin. The package is `py-pnet` on PyPI and `pnet` in Python. Plans, architecture decisions and stories are in `_bmad-output/initiative-python-bindings/`.

## Policy

- Never push to `main`, and merge a pull request only with the maintainer's approval. Work on a branch and open a pull request.
- Merging the release pull request publishes to PyPI, which can't be undone.
- Don't change version numbers, `CHANGELOG.md` or `.release-please-manifest.json`. release-please does that in its own pull request.
- Don't add attribution lines for AI tools to commits or pull requests.
- This repository is public. Keep personal data, real network addresses and paths of your computer out of code, captures and pull requests.
- Don't report anything to libpnet without the maintainer's approval. Correct pnet's mistakes in py-pnet and record them in the findings files below.
- Never run the root tests with `sudo` on a computer that is in use, and never change `/dev/bpf*`. CI runs them on machines that are thrown away.
- Don't use a bare `git stash`, because all worktrees share one stash. Make a commit on your branch instead.

## Where things are

- Opening a pull request, choosing its title or releasing: `CONTRIBUTING.md`.
- Changing the public API, errors, waiting, the packet macro or the parity check: read the matching decision (AD-1 to AD-17) in `_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md` first.
- Working on a story: `tickets/<epic>/tickets/` in the initiative folder. A finished story gets a `-result.md` next to it.
- Working around a mistake in pnet: `pnet-findings.md` in `epic-remaining-packets` for packets, `channels-plan.md` in `epic-datalink` for channels.
- Binding something from pnet or leaving it out: `parity/status.toml`. The parity check fails for anything that isn't listed there.

## Running and verifying

- Set up with `uv sync --locked`, then run `uv run pytest`. It leaves out the root tests.
- If linking on macOS fails with `library not found for -liconv`, the `cc` in your `PATH` isn't Apple's. Set `CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER=/usr/bin/cc`.
- Plain `cargo test` fails, because the build needs Python 3.12 or later and the tests start Python inside the test program. Tell both where Python is:

  ```sh
  export PYO3_PYTHON="$(uv run python -c 'import sys; print(sys.executable)')"
  export PYTHONHOME="$(uv run python -c 'import sys; print(sys.base_prefix)')"
  LD_LIBRARY_PATH="$PYTHONHOME/lib" DYLD_LIBRARY_PATH="$PYTHONHOME/lib" cargo test --locked
  ```

  Use a separate shell for this, because `PYTHONHOME` breaks other Python programs.
- After a change to the Python interface in Rust, run `uv run maturin generate-stubs --out src` and commit `src/pnet/_core.pyi`. Never edit that file by hand.
- Before you open a pull request, run the checks of the `lint` job in `.github/workflows/ci.yml`.
- CI lints on Linux only. For code that is specific to macOS, run the clippy line of that job on a Mac, and `uv run mypy --platform darwin`. The line sets `PYO3_PYTHON`, because plain `cargo clippy` may find a Python that is too old.
- Mark a test that needs root with `@pytest.mark.privileged` and put it in `tests/channels`.
- On macOS, the root tests of a pull request run only in the workflow "Channels on macOS", and only if the pull request changes one of its paths. It isn't a required check, so a pull request can be green although no root test ran on macOS. CI runs them there after the merge.

## Conventions that differ from defaults

- Call pnet through `contain` in `src/support/guard.rs`, because pnet panics on some input.
- Let every blocking call wait in `Direction::wait` in `src/channels/wait.rs`. Otherwise it ignores Ctrl-C and blocks other threads.
- Convert system errors with `os_error` in `src/channels/errors.rs`. PyO3's own conversion loses the `errno`.
- Keep to Rust 1.85, the `rust-version` in `Cargo.toml`. Newer syntax such as `if let ... && ...` compiles on stable and then fails in CI.

## Known pitfalls

- `uv run` rebuilds the module after a change in Rust, but `.venv/bin/python` doesn't. After switching branches it tests the old build.
- CI machines can stall. In timed tests, measure up to 3 times and require one run within the tight limit, instead of raising the limit.
- A macOS job without any steps got no machine. The workflow "Restart jobs without a machine" restarts it, so don't rerun it yourself unless no run of that workflow looks after it any more. Don't push while it waits, because that puts it at the end of the queue.
