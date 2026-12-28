# Changelog

## [0.2.0-alpha.3](https://github.com/flnat/py-pnet/compare/v0.2.0-alpha.2...v0.2.0-alpha.3) (2026-12-27)


### Features

* add DHCP, VXLAN, flow control, capture headers and ICMPv6 echo ([#14](https://github.com/flnat/py-pnet/issues/14)) ([44571e8](https://github.com/flnat/py-pnet/commit/44571e8ee88daf27e029ca2e147d37cda7dea13a))
* add DNS ([#21](https://github.com/flnat/py-pnet/issues/21)) ([1d2b273](https://github.com/flnat/py-pnet/commit/1d2b2732ad975e129ebe5f9a6311a03b9af7e08c))
* add GRE ([#18](https://github.com/flnat/py-pnet/issues/18)) ([33d808c](https://github.com/flnat/py-pnet/commit/33d808cefd074dbf8ef1c4a3793c9a40ab26edc4))
* add IPv6 extension headers ([#16](https://github.com/flnat/py-pnet/issues/16)) ([d2acd5c](https://github.com/flnat/py-pnet/commit/d2acd5c9c48db3d9d7a2a2afed95a5325e9b0b13))
* add IPv6 neighbour discovery ([#17](https://github.com/flnat/py-pnet/issues/17)) ([abea3fd](https://github.com/flnat/py-pnet/commit/abea3fdc6522e3b766b6c6fae73c824c7be36ed4))


### Bug Fixes

* refuse a payload after a header that was cut off ([#23](https://github.com/flnat/py-pnet/issues/23)) ([5562ad0](https://github.com/flnat/py-pnet/commit/5562ad0596680df573c5da64b40cdb30cc801635))

## [0.2.0-alpha.2](https://github.com/flnat/py-pnet/compare/v0.2.0-alpha.1...v0.2.0-alpha.2) (2026-12-27)


### Bug Fixes

* end the IPv4 payload at total_length when the header length is too small ([a0fd48b](https://github.com/flnat/py-pnet/commit/a0fd48b4ee92500aba588d0e217ccdb0cb8d902d))
* leave bytes beyond the UDP length out of the checksum ([a0fd48b](https://github.com/flnat/py-pnet/commit/a0fd48b4ee92500aba588d0e217ccdb0cb8d902d))
* raise an error when checksum=None needs IP addresses that the packet does not know ([a0fd48b](https://github.com/flnat/py-pnet/commit/a0fd48b4ee92500aba588d0e217ccdb0cb8d902d))
