# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| `ieee802154` | optional (`ieee802154-bridge`) | `0.6.1` | 0BSD | https://crates.io/crates/ieee802154 , https://github.com/rust-iot/rust-ieee802.15.4 | 2026-12-23: Cargo.toml and LICENSE of 0.6.1 read (zero-clause BSD, accepted in `standards/licensing.md`). Its dependencies `ccm` 0.4.4, `cipher` 0.3.0, `hash32` 0.2.1, `hash32-derive` 0.1.1 and `aead` 0.4.3 declare MIT OR Apache-2.0, `byteorder` 1.5.0 Unlicense OR MIT; licence files read on docs.rs, except for `hash32-derive`, whose package contains none |
| `byte` | optional (`ieee802154-bridge`) | `0.2.4` | MIT OR Apache-2.0 (`license = "MIT/Apache-2.0"`) | https://crates.io/crates/byte | 2026-12-23: Cargo.toml and LICENSE of 0.2.4 and 0.2.7 read on docs.rs; the package contains the MIT text only |
| `proptest` | dev | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| `libfuzzer-sys` | fuzz harness only | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

Specifications consulted (cited, not copied):

- IEEE Std 802.15.4-2006: §7.2.1 general MAC frame format, §7.2.1.1.5 PAN ID compression, §7.2.1.9 FCS, §7.2.2.1 beacon frame format, §7.2.2.1.2 superframe specification, §7.6.2 auxiliary security header.
- IEEE Std 802.15.4-2015: §7.2.2 frame control, Table 7-2 PAN ID field presence, §7.4.2 header IE format, §9.4 auxiliary security header.
- Zigbee Specification, document 05-3474 (revision 21; Connectivity Standards Alliance public download): §2.2.5.1 APS frame format, §3.3.1 NWK frame format, §3.6.7 NWK information in MAC beacons, §4.5.1 auxiliary frame header.
- CRC-16/KERMIT parameters and check value: "Catalogue of parametrised CRC algorithms" (reveng), public.
