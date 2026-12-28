# Changelog

## [0.2.0-alpha.4](https://github.com/flnat/py-pnet/compare/v0.2.0-alpha.3...v0.2.0-alpha.4) (2026-12-28)


### Features

* add raw IP channels in `pnet.transport` ([5136342](https://github.com/flnat/py-pnet/commit/5136342fc31dc976f474f42ab5f8bcffd630d6fc))
* capture and send frames on Linux ([#25](https://github.com/flnat/py-pnet/issues/25)) ([e4ddc17](https://github.com/flnat/py-pnet/commit/e4ddc176959ecf33d62c4a1adbeb0c88bdd9a1c1))
* capture and send frames on macOS ([#32](https://github.com/flnat/py-pnet/issues/32)) ([c12a00e](https://github.com/flnat/py-pnet/commit/c12a00ee8b4f15dfa75dcfb6907bbbde7a2bf39c))
* exchange whole IPv4 packets with `whole_packets` ([583d9a3](https://github.com/flnat/py-pnet/commit/583d9a309f1a76bec06c27a5ad429d5f84aeaa11))
* list network interfaces ([#22](https://github.com/flnat/py-pnet/issues/22)) ([e406524](https://github.com/flnat/py-pnet/commit/e40652421de9e09de89d8f36ff7dec500f676401))
* set the TTL and ECN of raw IP channels ([06c3e91](https://github.com/flnat/py-pnet/commit/06c3e91a667851a3c9a75adcef1339f9b77accc1))
* tune captures on Linux ([#34](https://github.com/flnat/py-pnet/issues/34)) ([d438375](https://github.com/flnat/py-pnet/commit/d438375d6c789e2647632775a52f134545b70fc5))
* wait for raw IP channels with `select` and `selectors` ([583d9a3](https://github.com/flnat/py-pnet/commit/583d9a309f1a76bec06c27a5ad429d5f84aeaa11))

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
