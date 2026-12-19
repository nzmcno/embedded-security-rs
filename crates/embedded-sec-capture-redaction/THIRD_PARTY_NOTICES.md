# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| hmac | optional (`pseudonymize`) | `0.12`, `default-features = false` | MIT OR Apache-2.0 | https://crates.io/crates/hmac , https://github.com/RustCrypto/MACs | 2026-12-19, crates.io API license field for 0.12.1; LICENSE files at that exact version not inspected (UNVERIFIED) |
| sha2 | optional (`pseudonymize`) | `0.10`, `default-features = false` | MIT OR Apache-2.0 | https://crates.io/crates/sha2 , https://github.com/RustCrypto/hashes | 2026-12-19, crates.io API for 0.10.9; local source `sha2-0.10.9` present, LICENSE files not inspected (UNVERIFIED) |
| zeroize | optional (`pseudonymize`) | `>=1.6, <1.9`, `default-features = false` | Apache-2.0 OR MIT | https://crates.io/crates/zeroize , https://github.com/RustCrypto/utils | 2026-12-19, crates.io API for 1.8.2 (UNVERIFIED file inspection) |
| digest (transitive via hmac/sha2) | transitive | `0.10` | MIT OR Apache-2.0 | https://crates.io/crates/digest | local source `digest-0.10.7` used to verify `Mac` API; LICENSE not inspected (UNVERIFIED) |
| proptest | dev-dependency (host only) | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-19, crates.io metadata; not shipped |
| libfuzzer-sys | fuzz harness only | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | UNVERIFIED; separate `fuzz/` package, not shipped |

Other transitive dependencies of `sha2` 0.10 (`cfg-if`, `cpufeatures`, `block-buffer`, `crypto-common`, `generic-array`, `typenum`, `version_check`) are permissively licensed per their crates.io metadata; to be confirmed with `cargo deny` in the validation phase.

No code is copied from any dependency or tool (tcpdump, Wireshark, tcprewrite, pktanon, Crypto-PAn implementations).

Specifications consulted (cited, paraphrased, not copied):

- IEEE 802.3 (Ethernet II header), IEEE 802.1Q / 802.1ad (VLAN tags), IEEE 802 EUI-48 I/G and U/L bits.
- IEEE 802.11-2020 §9.2.3, §9.2.4 (Frame Control, address fields, QoS Control, HT Control), §9.3 (control frame formats).
- Radiotap header definition, https://www.radiotap.org/ (version, `it_len`).
- RFC 768 (UDP), RFC 791 §3.1 (IPv4), RFC 826 (ARP), RFC 1042 (LLC/SNAP encapsulation), RFC 1071 (Internet checksum), RFC 8200 §3, §4, §8.1 (IPv6), RFC 9293 §3.1 (TCP).
- RFC 2104 (HMAC) and FIPS 180-4 (SHA-256), implemented by RustCrypto, not here.
- Fixture addresses: RFC 5737 and RFC 3849 documentation ranges; locally administered MACs.
