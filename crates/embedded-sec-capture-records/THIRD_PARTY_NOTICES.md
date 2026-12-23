# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| embedded-io | optional (`embedded-io` feature) | `0.6.1`, `default-features = false` | MIT OR Apache-2.0 | https://crates.io/crates/embedded-io , https://github.com/rust-embedded/embedded-hal | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.6.1 read on docs.rs |
| proptest | dev-dependency (host only) | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz harness only | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No code is copied from any dependency or tool.

Specifications consulted (cited, paraphrased, not copied):

- draft-ietf-opsawg-pcap, "PCAP Capture File Format", revisions -04 and -09 (https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/), §4 File Header, §5 Packet Record. Checked 2026-12-19.
- tcpdump.org LINKTYPE registry, https://www.tcpdump.org/linktypes.html. Checked 2026-12-19. Only numeric values and names are used.
