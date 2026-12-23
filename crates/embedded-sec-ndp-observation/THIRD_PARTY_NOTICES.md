# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency only | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy); it declares `rust-version` 1.88, which affects host tests only |
| libfuzzer-sys | fuzz harness only (`fuzz/`, separate package) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies. No third-party code is copied into this package. No code
from arpwatch, ndpmon, Wireshark, Scapy, smoltcp or other tools was consulted;
the crates listed in `docs/design.md` were evaluated through their documentation only.

Specifications consulted (cited, paraphrased, not copied):

- RFC 4861 (Neighbor Discovery): §4.1-§4.6 message and option formats; §6.1.1, §6.1.2, §7.1.1, §7.1.2, §8.1 validation; §6.2.3 option splitting; §7.2.3 / §7.2.5 cache update and override semantics.
- RFC 4443 §2.3 (ICMPv6 checksum); RFC 8200 §8.1 (pseudo-header) and §5 (minimum link MTU 1280); RFC 1071 (one's-complement sum).
- RFC 4862 §5.4 (Duplicate Address Detection) and §5.5.3 (Prefix Information processing).
- RFC 4191 §2.1-§2.3 (router preference, Route Information option).
- RFC 8106 §5.1, §5.2 (RDNSS, DNSSL); RFC 1035 §2.3.4, §3.1 (name/label limits, wire format).
- RFC 8781 §4 (PREF64); RFC 8910 §2.3 (Captive-Portal option).
- RFC 6105 (RA-Guard concepts), RFC 6980 §5 (fragmented ND), RFC 7113 (RA-Guard evasion), RFC 6275 §7.1/§7.2 (H and R flags), RFC 4389 (P flag).
- RFC 4291 §2.5.2, §2.5.6, §2.7, §2.7.1 (address classes, solicited-node multicast); RFC 2464 §7/§8 (Ethernet multicast mapping, link-layer option length).
- Fixture conventions: RFC 3849 (2001:db8::/32), RFC 2606 (example.org), IEEE 802 locally administered MAC addresses.
- FNV-1a 64-bit parameters (offset basis 0xcbf29ce484222325, prime 0x100000001b3), public domain algorithm description.
