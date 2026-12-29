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

### Fix an older version

Once 1.1 is published, the last two minor versions get security fixes. An older version gets a branch only when it needs a fix. For 1.0, this works as follows:

1. Create the branch `1.0.x` from the last tag of 1.0, such as `v1.0.3`.
2. Change two repository settings: let the environment `pypi` deploy from `1.0.x`, and protect the branch with the same rules as `main`. Take the names of the required checks from the `ci.yml` of that branch, because a check that doesn't exist there blocks every pull request.
3. Open a pull request titled `chore: ...` against `1.0.x` that sets `"versioning": "always-bump-patch"` and `"make-latest": false` in `release-please-config.json`. Otherwise a `feat` leads to 1.1.0, and GitHub marks the old version as the latest one.
4. Open the pull request with the fix against `1.0.x`. If `main` has the same problem, fix it there too.
5. release-please then opens a release pull request for `1.0.x`. Approve its checks and merge it as described above.

Dependabot's security updates look only at `main`. The packages contain Rust crates, so check the older version by hand if one of them has a security problem.

The changelog on `main` doesn't get the entry for the older version. The [releases page](https://github.com/flnat/py-pnet/releases) lists all versions.

## macOS jobs without a machine

GitHub often has no free macOS machine and cancels the job after about 15 minutes, before its first step. The workflow "Restart jobs without a machine" restarts such a job 10 minutes later, until it got a machine or the run had 10 attempts. After that, rerun it by hand. To stop the restarts, cancel every run of that workflow for it.
