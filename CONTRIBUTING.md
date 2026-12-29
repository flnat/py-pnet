# Contributing

## Pull requests

Pull requests are squash-merged, so each one becomes a single commit on `main` with the pull request title as its message. release-please builds the version and the changelog from these titles. They follow [Conventional Commits](https://www.conventionalcommits.org):

- `feat: ...` and `fix: ...` appear in the changelog and lead to a release.
- `feat!: ...` marks a breaking change. [Versions and support](docs/versions.md) says what counts as one.
- `docs:`, `ci:`, `test:`, `refactor:`, `build:` and `chore:` don't lead to a release.

If a pull request holds several changes for the changelog, list them in its description. They replace the title in the changelog:

```text
BEGIN_COMMIT_OVERRIDE
fix: first change

fix: second change
END_COMMIT_OVERRIDE
```

## Releases

release-please keeps a release pull request open with the next version and changelog. **Merging it publishes to PyPI**, once every package has passed the tests. An uploaded version can't be replaced.

Before you merge it:

1. Choose **Approve workflows to run** on the pull request. GitHub holds its checks until a person does this, and again after each update by release-please.
2. Wait until all checks pass.

If a job fails after the merge, rerun the failed jobs of the Release workflow.

To stop an upload, cancel the Release run if it is running, and every run of "Restart jobs without a machine" for it.

## macOS jobs without a machine

GitHub often has no free macOS machine and cancels the job after about 15 minutes, before its first step. The workflow "Restart jobs without a machine" restarts such a job 10 minutes later, until it got a machine or the run had 10 attempts. After that, rerun it by hand. To stop the restarts, cancel every run of that workflow for it.
