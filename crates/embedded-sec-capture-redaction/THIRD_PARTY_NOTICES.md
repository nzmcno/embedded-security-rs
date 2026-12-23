# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| hmac | optional (`pseudonymize`) | `0.12`, `default-features = false` | MIT OR Apache-2.0 | https://crates.io/crates/hmac , https://github.com/RustCrypto/MACs | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.12.1 read on docs.rs |
| sha2 | optional (`pseudonymize`) | `0.10`, `default-features = false` | MIT OR Apache-2.0 | https://crates.io/crates/sha2 , https://github.com/RustCrypto/hashes | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.10.9 read on docs.rs |
| zeroize | optional (`pseudonymize`) | `>=1.6, <1.9`, `default-features = false` | Apache-2.0 OR MIT | https://crates.io/crates/zeroize , https://github.com/RustCrypto/utils | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.8.2 read on docs.rs |
| digest (transitive via hmac/sha2) | transitive | `0.10` | MIT OR Apache-2.0 | https://crates.io/crates/digest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.10.7 read on docs.rs |
| proptest | dev-dependency (host only) | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz harness only | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

Other transitive dependencies of `sha2` 0.10 (`cfg-if`, `cpufeatures`, `block-buffer`, `crypto-common`, `generic-array`, `typenum`, `version_check`) are permissively licensed per their crates.io metadata; to be confirmed with `cargo deny` in the validation phase.

No code is copied from any dependency or tool (tcpdump, Wireshark, tcprewrite, pktanon, Crypto-PAn implementations).

Specifications consulted (cited, paraphrased, not copied):

- IEEE 802.3 (Ethernet II header), IEEE 802.1Q / 802.1ad (VLAN tags), IEEE 802 EUI-48 I/G and U/L bits.
- IEEE 802.11-2020 §9.2.3, §9.2.4 (Frame Control, address fields, QoS Control, HT Control), §9.3 (control frame formats).
- Radiotap header definition, https://www.radiotap.org/ (version, `it_len`).
- RFC 768 (UDP), RFC 791 §3.1 (IPv4), RFC 826 (ARP), RFC 1042 (LLC/SNAP encapsulation), RFC 1071 (Internet checksum), RFC 8200 §3, §4, §8.1 (IPv6), RFC 9293 §3.1 (TCP).
- RFC 2104 (HMAC) and FIPS 180-4 (SHA-256), implemented by RustCrypto, not here.
- Fixture addresses: RFC 5737 and RFC 3849 documentation ranges; locally administered MACs.
