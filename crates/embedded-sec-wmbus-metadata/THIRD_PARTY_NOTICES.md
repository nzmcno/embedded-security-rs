# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| hmac | optional (`pseudonymize`) | 0.12 | MIT OR Apache-2.0 | https://crates.io/crates/hmac | taken from `embedded-sec-wifi-inventory` (2026-12-23, 0.12.1 read there); not read again |
| sha2 | optional (`pseudonymize`) | 0.10 | MIT OR Apache-2.0 | https://crates.io/crates/sha2 | taken from `embedded-sec-wifi-inventory` (2026-12-23, 0.10.9 read there); not read again |
| zeroize | optional (`pseudonymize`) | >=1.6, <1.9 | Apache-2.0 OR MIT | https://crates.io/crates/zeroize | taken from `embedded-sec-wifi-inventory` (2026-12-23, 1.8.2 read there); not read again |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | from the project brief (2026-12-23, 1.12.0); not read again |
| libfuzzer-sys | fuzz harness only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | from the project brief (2026-12-23, 0.4.13; no NCSA text in the archive); not read again |

No runtime dependency by default. Transitive crates of `pseudonymize` (exact versions are not known before
`cargo tree` runs):

| Crate | Pulled in by | SPDX | License checked |
|---|---|---|---|
| `digest` 0.10 | `hmac`, `sha2` | MIT OR Apache-2.0 | taken from `embedded-sec-wifi-inventory` |
| `block-buffer` 0.10 | `digest` | MIT OR Apache-2.0 | `license` field of 0.12.1 only (local copy) |
| `crypto-common` 0.1 | `digest` | MIT OR Apache-2.0 | `license` field of 0.2.2 only (local copy) |
| `subtle` 2 | `digest` (feature `mac`) | **BSD-3-Clause** | 2.6.1, field and file (local copy) |
| `generic-array` 0.14 | `block-buffer`, `crypto-common` | **MIT** | 0.14.7, field and file (local copy) |
| `typenum` 1 | `crypto-common`, `generic-array` | MIT OR Apache-2.0 | `license` field of 1.20.1 (local copy) |
| `version_check` 0.9 | build of `generic-array` | MIT/Apache-2.0 | `license` field of 0.9.5 (local copy) |
| `cfg-if` 1 | `sha2` | MIT OR Apache-2.0 | `license` field of 1.0.5 (local copy) |
| `cpufeatures` 0.2 | `sha2`, only on x86 and aarch64 | MIT OR Apache-2.0 | `license` field of 0.3.1 only (local copy) |
| `libc` 0.2 | `cpufeatures`, only on some aarch64 hosts | MIT OR Apache-2.0 | `license` field of 0.2.191 (local copy) |

`subtle` and `generic-array` are not dual licensed. Whoever ships a binary with this feature must keep their
notices.

Compared, not used and not copied: `mbus-kit` 0.5.0 (MIT OR Apache-2.0), `m-bus-parser`, `m-bus-core`,
`m-bus-application-layer`, `m-bus-oms-rules` and `wireless-mbus-link-layer` 0.9.0 (MIT), `smgw-lmn` 0.10.0
(MIT OR Apache-2.0).

Documents, cited and put in own words:

- OMS Specification Vol. 2, issues 5.0.1, 4.1.2, 4.0.2 and 3.0.1, Annex E release B 2.0.3, Annex F release C and
  Annex N release E (both 2023-12). Copyright Open
  Metering System Group e.V. No text or example telegram was copied.
- BSI TR-03109-1 version 1.1.
- C. Brunschwiler, "Wireless M-Bus Security", Compass Security, version 1.01, 2013.
- STMicroelectronics AN4772 (frame formats).
- CRC catalogue, entry CRC-16/EN-13757 (https://reveng.sourceforge.io/crc-catalogue/16.htm).
- RFC 5246 §6.2.1 and RFC 2104.
