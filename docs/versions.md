# Versions and support

py-pnet is in beta. The features for 1.0 are complete, and what this page says applies from version 1.0 on. Until then, a new beta can still change something. The [changelog](https://github.com/flnat/py-pnet/blob/main/CHANGELOG.md) names every breaking change.

## What only a new major version changes

From 1.0 on, version numbers follow [Semantic Versioning](https://semver.org). Code that uses only what the [API reference](reference.md) lists keeps working until 2.0. This covers:

- the names of modules, classes, functions, constants, fields and arguments, also if a newer pnet uses other names
- which types an argument accepts, and which type a field or a result has
- the bytes that the same arguments build, with the same defaults
- what `parse` accepts, and where a packet ends
- the type of an error, and the `errno` of errors from the system

## What every new version can change

- **Additions:** new packet types, fields, constants, methods and optional arguments. A number without a name can get one.
- **Corrections:** if py-pnet does something else than its documentation or the standard of a protocol says, that is a bug. Its correction can change a result. The changelog names it.
- **Texts:** the text of an error and the output of `repr`. Look at the type and the `errno` of an error instead.
- **Internals:** everything whose name starts with an underscore, such as `pnet._core`, and everything that the reference doesn't list.
- **Type hints:** they can become more exact, so that a type checker finds more mistakes.

A name that is going away in the next major version first raises a `DeprecationWarning`, in at least one version before it.

## Supported versions of Python

py-pnet supports each version of Python from 3.12 on for as long as [Python itself gets security fixes](https://devguide.python.org/versions/). That is about 5 years for each. After that, a new minor version of py-pnet can drop it, and pip then installs the last one that still works.

A new version of Python works from its first day, because one package fits all later versions too. The tests run with the oldest and the newest supported version.

## Supported systems

| System | Works from | Tests run on |
|---|---|---|
| Linux with glibc, x86_64 | glibc 2.17 | Ubuntu 26.04 |
| Linux with glibc, arm64 | glibc 2.17 | Ubuntu 24.04. Channels are not tested for each version. |
| macOS, arm64 | macOS 11 | macOS 26 |
| macOS, x86_64 | macOS 10.12 | macOS 26 on arm64, through Rosetta. Channels are not tested. |

A new minor version can need a newer system, if the tools that build the packages no longer support the old one. pip then installs the last version that still works.

There are no packages for Windows and for Linux with musl, such as Alpine. On Alpine, pip builds py-pnet from source, which needs Rust and is not tested.

## Security fixes

Only the latest version gets fixes, so there are none for older major versions. [Report a vulnerability privately](https://github.com/flnat/py-pnet/security/advisories/new).
