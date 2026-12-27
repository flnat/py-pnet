# Contributing

## Pull requests

Pull requests are squash-merged, so each one becomes a single commit on `main` with the pull request title as its message. release-please builds the version and the changelog from these titles. They follow [Conventional Commits](https://www.conventionalcommits.org):

- `feat: ...` and `fix: ...` appear in the changelog and lead to a release.
- `feat!: ...` marks a breaking change.
- `docs:`, `ci:`, `test:`, `refactor:`, `build:` and `chore:` don't lead to a release.

If a pull request holds several changes for the changelog, list them in its description. They replace the title in the changelog:

```text
BEGIN_COMMIT_OVERRIDE
fix: first change

fix: second change
END_COMMIT_OVERRIDE
```

## Releases

release-please keeps a release pull request open with the next version and changelog. **Merging it publishes to PyPI**, once every package has passed the tests.

If a build fails after the merge, rerun the failed jobs of the Release workflow. An uploaded version can't be replaced.
