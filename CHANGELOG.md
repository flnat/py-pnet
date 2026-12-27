# Changelog

## [0.2.0-alpha.2](https://github.com/flnat/py-pnet/compare/v0.2.0-alpha.1...v0.2.0-alpha.2) (2026-12-27)


### Bug Fixes

* end the IPv4 payload at total_length when the header length is too small ([a0fd48b](https://github.com/flnat/py-pnet/commit/a0fd48b4ee92500aba588d0e217ccdb0cb8d902d))
* leave bytes beyond the UDP length out of the checksum ([a0fd48b](https://github.com/flnat/py-pnet/commit/a0fd48b4ee92500aba588d0e217ccdb0cb8d902d))
* raise an error when checksum=None needs IP addresses that the packet does not know ([a0fd48b](https://github.com/flnat/py-pnet/commit/a0fd48b4ee92500aba588d0e217ccdb0cb8d902d))
