# Security policy

## Supported versions

py-pnet is in beta, and only the latest release on PyPI gets security fixes. From 1.0 on, the last two minor versions get them. [Versions and support](docs/versions.md#security-fixes) explains this.

## Report a vulnerability

Please don't open a public issue. [Report it privately on GitHub](https://github.com/flnat/py-pnet/security/advisories/new) instead, with:

- the version of py-pnet, Python and your operating system
- the bytes or code that trigger the problem
- what happens, and what you expected

Bytes that make py-pnet crash the interpreter, read memory out of bounds or hang are vulnerabilities. Malformed bytes that raise a `PacketError`, or that parse into fields that make no sense, are not: `parse` checks only the size of the header.

Problems in pnet itself belong to [libpnet](https://github.com/libpnet/libpnet). If you're not sure which one is at fault, report it here.
