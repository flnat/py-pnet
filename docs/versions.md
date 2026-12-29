# Versions and support

This page says what a new version of py-pnet can change, and which versions of Python and which systems are supported. It applies to version 1.0 and later. The [changelog](https://github.com/flnat/py-pnet/blob/main/CHANGELOG.md) names every breaking change.

## What only a new major version changes

Version numbers follow [Semantic Versioning](https://semver.org). Code that uses only what the [API reference](reference.md) lists, and the members of its enums, keeps working until 2.0. This covers:

- the names of modules, classes, functions, constants, fields and arguments, also if a newer pnet uses other names
- which types an argument accepts, and which type a field or a result has
- the bytes that the same arguments build, with the same defaults
- what `parse` accepts, and where a packet ends
- the type of an error, and the `errno` of errors from the system
- that packets never change, so threads can share them

## What every new version can change

- **Additions:** new packet types, fields, constants, methods and optional arguments. Something that raises an error today can work later. A number without a name, such as `ICMPv6Type(143)`, can get one, and is then no longer called `UNKNOWN_143`.
- **Corrections:** if py-pnet does something else than its documentation or the standard of a protocol says, that is a bug. Its correction can change a result. The changelog names it.
- **Texts:** the text of an error and the output of `repr`. Look at the type and the `errno` of an error instead.
- **Internals:** everything whose name starts with an underscore, such as `pnet._core`, and everything that the reference doesn't list.
- **More exact types:** a result, a field or an error can become a subclass of the type that it has today. So use `isinstance` and `except`, and don't compare types with `is` or `==`.
- **Type hints:** they can become more exact, so that a type checker finds more mistakes.
- **Pickles:** another version may not be able to read a pickled packet. The guide says [how to keep packets](guide.md#copy-and-send-to-other-processes) instead.

A name that is going away in the next major version first raises a `DeprecationWarning`, in at least one version before it.

## Supported versions of Python

py-pnet supports each version of Python from 3.12 on for as long as [Python itself gets security fixes](https://devguide.python.org/versions/). That is about 5 years for each. After that, a new minor version of py-pnet can drop it, and pip then installs the last one that still works.

pip can install py-pnet on a new version of Python from its first day. We then test it there and correct what does not work. The tests run with the oldest and the newest supported version. For the free-threaded builds of Python there are no packages, and they are not tested.

## Supported systems

| System | Built for | Tests run on |
|---|---|---|
| Linux with glibc, x86_64 | glibc 2.17 | the current Ubuntu on GitHub |
| Linux with glibc, arm64 | glibc 2.17 | Ubuntu 24.04 |
| macOS, arm64 | macOS 11 | the current macOS on GitHub |
| macOS, x86_64 | macOS 10.12 | the same on arm64, through Rosetta. Channels are not tested. |

Nothing tests the oldest systems, and Python itself can need a newer one. From python.org, Python 3.12 and 3.13 need macOS 10.13, and Python 3.14 and 3.15 need macOS 10.15.

A new minor version can need a newer system, if the tools that build the packages no longer support the old one. On an older system, `pip install --prefer-binary py-pnet` installs the last version that still works.

What a channel receives also depends on the operating system. The guide lists the [limits that we know](channels.md#limits).

There are no packages for Windows, for Linux with musl, such as Alpine, and for other processors, such as 32-bit ARM. On Linux, pip then builds py-pnet from source, which needs Rust and is not tested. Every new version can need a newer Rust for that.

## Security fixes

The last two minor versions get security fixes, each as a new patch version. If 1.3 is the newest, these are 1.3 and 1.2. If 2.0 is the newest, these are 2.0 and the last 1.x, and once 2.1 is out, 1.x gets no more fixes. Until 1.1 comes out, it is only 1.0. All other fixes come only in the newest version.

Pre-releases, such as 1.0.0b1, don't count and get no fixes.

[Report a vulnerability privately](https://github.com/flnat/py-pnet/security/advisories/new).
