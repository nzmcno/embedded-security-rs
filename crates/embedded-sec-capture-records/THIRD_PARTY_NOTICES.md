# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| embedded-io | optional (`embedded-io` feature) | `0.6.1`, `default-features = false` | MIT OR Apache-2.0 | https://crates.io/crates/embedded-io , https://github.com/rust-embedded/embedded-hal | 2026-12-19, crates.io API license field for 0.6.1; LICENSE files at the exact version not inspected (UNVERIFIED) |
| proptest | dev-dependency (host only) | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-19, crates.io metadata; not shipped |
| libfuzzer-sys | fuzz harness only | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | UNVERIFIED; separate `fuzz/` package, not shipped |

No code is copied from any dependency or tool.

Specifications consulted (cited, paraphrased, not copied):

- draft-ietf-opsawg-pcap, "PCAP Capture File Format", revisions -04 and -09 (https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/), §4 File Header, §5 Packet Record. Checked 2026-12-19.
- tcpdump.org LINKTYPE registry, https://www.tcpdump.org/linktypes.html. Checked 2026-12-19. Only numeric values and names are used.
