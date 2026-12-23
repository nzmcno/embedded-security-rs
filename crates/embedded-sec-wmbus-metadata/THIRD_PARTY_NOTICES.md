# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| hmac | optional (`pseudonymize`) | 0.12 | MIT OR Apache-2.0 | https://crates.io/crates/hmac | taken from `embedded-sec-wifi-inventory` (2026-12-23, 0.12.1 read there); not read again |
| sha2 | optional (`pseudonymize`) | 0.10 | MIT OR Apache-2.0 | https://crates.io/crates/sha2 | taken from `embedded-sec-wifi-inventory` (2026-12-23, 0.10.9 read there); not read again |
| zeroize | optional (`pseudonymize`) | >=1.6, <1.9 | Apache-2.0 OR MIT | https://crates.io/crates/zeroize | taken from `embedded-sec-wifi-inventory` (2026-12-23, 1.8.2 read there); not read again |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | from the project brief (2026-12-23, 1.12.0); not read again |
| libfuzzer-sys | fuzz harness only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | from the project brief (2026-12-23, 0.4.13; no NCSA text in the archive); not read again |

No runtime dependency by default. The transitive crates of `pseudonymize` are listed in
`../embedded-sec-wifi-inventory/THIRD_PARTY_NOTICES.md`, which uses the same versions. Among them, `subtle`
is BSD-3-Clause and `generic-array` is MIT only.

Compared, not used and not copied: `mbus-kit` 0.5.0 (MIT OR Apache-2.0), `m-bus-parser`, `m-bus-core`,
`m-bus-application-layer`, `m-bus-oms-rules` and `wireless-mbus-link-layer` 0.9.0 (MIT), `smgw-lmn` 0.10.0
(MIT OR Apache-2.0).

Documents, cited and put in own words:

- OMS Specification Vol. 2, issues 5.0.1, 4.1.2, 4.0.2 and 3.0.1, and Annex E release B 2.0.3. Copyright Open
  Metering System Group e.V. No text or example telegram was copied.
- BSI TR-03109-1 version 1.1.
- C. Brunschwiler, "Wireless M-Bus Security", Compass Security, version 1.01, 2013.
- CRC catalogue, entry CRC-16/EN-13757 (https://reveng.sourceforge.io/crc-catalogue/16.htm).
- RFC 5246 §6.2.1 and RFC 2104.
