# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency only | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz harness only (`fuzz/`, separate package) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies. No third-party code is copied into this package. No code from arpwatch, Wireshark, Zeek, Scapy or other tools was consulted.

Specifications consulted (cited, not copied):

- RFC 826 (ARP packet format, field order, merge semantics).
- RFC 5227 §2.1.1 (ARP Probe, sender IP 0.0.0.0) and §2.3 (ARP Announcement).
- RFC 5944 §4.6 (gratuitous ARP definition).
- IANA "Address Resolution Protocol (ARP) Parameters" (hardware type 1, operation codes 1/2; 3 = RARP request per RFC 903, 8 = InARP request per RFC 2390).
- IEEE 802 address conventions (I/G bit = group address, U/L bit = locally administered), IEEE 802.1Q tag layout (TPID 0x8100, 12-bit VID).
- RFC 5737 documentation addresses for fixtures.
