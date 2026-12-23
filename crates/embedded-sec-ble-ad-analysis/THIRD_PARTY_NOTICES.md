# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz harness only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Specifications consulted (cited, not copied):

- Bluetooth Core Specification, Vol 3 Part C §11 (advertising and scan response data format); Vol 3 Part B §2.5.1 (Bluetooth Base UUID); Vol 6 Part B §2.3.1 (legacy AdvData length); Vol 4 Part E (HCI LE Read Maximum Advertising Data Length range).
- Supplement to the Bluetooth Core Specification (CSS), Part A §1 (data type definitions and formats).
- Bluetooth SIG Assigned Numbers: Common Data Types, Company Identifiers (0x004C), 16-bit UUIDs (0xFEAA), URI schemes.
- Apple Proximity Beacon Specification (iBeacon layout; only the publicly documented field layout is used).
- Google Eddystone protocol specification, https://github.com/google/eddystone (Apache-2.0), frame layouts for UID, URL, TLM, EID.
