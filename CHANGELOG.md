# Changelog

## [1.0.0](https://github.com/flnat/py-pnet/compare/v1.0.0-beta.1...v1.0.0) (2026-12-29)


### Features

* keep the API stable until 2.0. The page [Versions and support](https://flnat.github.io/py-pnet/versions/) says what this covers. ([9e19c28](https://github.com/flnat/py-pnet/commit/9e19c288c51a5caac7fa6cab8ee84ce39671c34f))


### Bug Fixes

* raise a `ValueError` if a channel for ICMP has `version=6`, or one for ICMPv6 has `version=4`, which is the default. Until now such a channel opened, but no ping ever reached it. ([08e5667](https://github.com/flnat/py-pnet/commit/08e5667bcf30db8ca5fc24545a5bbea54b25dbd2))

## [1.0.0-beta.1](https://github.com/flnat/py-pnet/compare/v0.2.0-alpha.4...v1.0.0-beta.1) (2026-12-29)


### ⚠ BREAKING CHANGES

* `replace` raises a `PacketError` if new options, or other new content except for a payload, are shorter than a length that the packet was parsed with or that you passed. Before, the start of the payload was read as options, for example. Pass the length as `None` to compute it again, for example `ip.replace(options=[], header_length=None, total_length=None, checksum=None)`. A payload can still be shorter.
* `replace` raises a `PacketError` if a new payload, new options or other new content goes beyond a length that the packet was parsed with or that you passed. Before, the end was lost without a warning when somebody parsed the packet. Pass the length as `None` to compute it again, for example `ip.replace(payload=data, total_length=None, checksum=None)`. The error names the fields to pass. To keep a wrong length on purpose, pass it in the same call.
* `parse` leaves out the bytes after the end that a packet states, such as Ethernet padding. `bytes(packet)` and `len(packet)` no longer count them. The `payload` of the layer before still has them. The `payload` of a parsed `UDP` packet now ends at its `length`. If you need the bytes after a packet, take them from the bytes that you parsed: `data[len(packet):]`. The guide lists the types that this applies to.

### Features

* copy and pickle packets, options, addresses and network interfaces, for example with `multiprocessing` and `dataclasses.asdict` ([3da8b52](https://github.com/flnat/py-pnet/commit/3da8b528122c8e83987efcb989825557dc409b59))
* leave out bytes after the end of a parsed packet, such as Ethernet padding ([e2f98f5](https://github.com/flnat/py-pnet/commit/e2f98f5b75613401f91d59be9cc62fbc7181303c))
* look up numbers without a name, such as `ICMPv6Type(143)`. Until now, this raised a `ValueError`. Use `143 in ICMPv6Type` to find out whether a number has a name. ([3da8b52](https://github.com/flnat/py-pnet/commit/3da8b528122c8e83987efcb989825557dc409b59))
* raise an error if new content for `replace` goes beyond a length in the packet ([ee03e11](https://github.com/flnat/py-pnet/commit/ee03e11b0281ef4ccb8fbfb1b4bdfc6b33b9aedb))
* raise an error if new content for `replace` is shorter than a length in the packet, except for payloads ([c615852](https://github.com/flnat/py-pnet/commit/c6158528597d6223e15e9f5b66642952bceb5e9a))
* say in errors how to open a channel ([#42](https://github.com/flnat/py-pnet/issues/42)) ([3079279](https://github.com/flnat/py-pnet/commit/30792792f784012cadc64b31562b486796eaafa2))
* say what 1.0 promises, on the new page "Versions and support" ([1c468c7](https://github.com/flnat/py-pnet/commit/1c468c718e5c725876de385d6a6e1e8f54880bd1))


### Bug Fixes

* fill up new `data` of a parsed `NDPOption` and new `options` of a parsed `IPv6Extension` with zeros. Until now, the option after it could not be read, or the start of the payload was read as options. ([c615852](https://github.com/flnat/py-pnet/commit/c6158528597d6223e15e9f5b66642952bceb5e9a))
* show the payload of IPv4 and IPv6 packets that have a length of 0 ([e2f98f5](https://github.com/flnat/py-pnet/commit/e2f98f5b75613401f91d59be9cc62fbc7181303c))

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
