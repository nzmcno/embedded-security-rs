# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| sha2 | normal | 0.10 (`default-features = false`) | MIT OR Apache-2.0 | https://crates.io/crates/sha2 | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.10.9 read on docs.rs |
| subtle | normal | 2.5 (`default-features = false`) | BSD-3-Clause | https://crates.io/crates/subtle | 2026-12-19 (crates.io API; local registry subtle-2.6.1) |
| rsa | optional (`rsa`, default) | 0.9.10 (`default-features = false`) | MIT OR Apache-2.0 | https://crates.io/crates/rsa | 2026-12-19 (crate source rsa-0.9.10 Cargo.toml + LICENSE files read; rust-version 1.65) |
| p256 | optional (`ecdsa`) | 0.13.2 (`default-features = false, features = ["ecdsa"]`) | Apache-2.0 OR MIT | https://crates.io/crates/p256 | 2026-12-19 (crate source p256-0.13.2 Cargo.toml read; rust-version 1.65) |
| zeroize | optional (version cap only) | >=1.6, <1.9 | Apache-2.0 OR MIT | https://crates.io/crates/zeroize | 2026-12-19 (crates.io API; 1.8.2 rust-version 1.60) |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

Notable transitive dependencies (crates.io API metadata, 2026-12-19; license files at the exact
resolved versions UNVERIFIED until a lockfile exists): `num-bigint-dig` 0.8.6 (MIT/Apache-2.0,
rust 1.56), `num-traits`, `num-integer`, `num-iter` (MIT OR Apache-2.0), `libm` 0.2 (MIT),
`smallvec` 1 (MIT OR Apache-2.0), `lazy_static` 1 + `spin` 0.9 (MIT OR Apache-2.0 / MIT),
`digest` 0.10, `const-oid` 0.9, `pkcs1` 0.7.5, `pkcs8` 0.10.2, `spki` 0.7.3, `der` 0.7,
`signature` 2.2, `rand_core` 0.6 (MIT OR Apache-2.0 / Apache-2.0 OR MIT), `generic-array` 0.14
(MIT), `typenum` (MIT OR Apache-2.0); with `ecdsa`: `ecdsa` 0.16.9, `elliptic-curve` 0.13.8,
`primeorder` 0.13, `crypto-bigint` 0.5.5, `sec1` 0.7.3, `base16ct` 0.2, `ff` 0.13, `group` 0.13,
`rfc6979` 0.4, `hmac` 0.12 (all Apache-2.0 OR MIT / MIT OR Apache-2.0). All permissive.

## Test vectors (redistributed in `tests/common/wycheproof.rs`)

- **Project Wycheproof** (Google / C2SP), https://github.com/C2SP/wycheproof, commit
  `cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14), files
  `testvectors_v1/rsa_pss_3072_sha256_mgf1_32_test.json` (tcIds 1, 2, 7, 8, 62, 67, 71, 73, 99,
  102, 108) and `testvectors_v1/ecdsa_secp256r1_sha256_p1363_test.json` (tcIds 1, 4, 12, 19, 61, 62).
  Licensed under the Apache License, Version 2.0 (`LICENSE` at that commit, checked 2026-12-19).
  Values are copied unchanged (hex); the leading `00` sign byte of the RSA modulus and of the P-256 `wy` coordinate is dropped.
  Copyright the Wycheproof authors; see the upstream repository for the full notice.

## Specifications and sources consulted (facts cited, nothing copied)

- Espressif ESP-IDF Programming Guide v6.1.1, Secure Boot v2 (ESP32-S3 and ESP32-C6 pages):
  https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/security/secure-boot-v2.html ,
  https://docs.espressif.com/projects/esp-idf/en/stable/esp32c6/security/secure-boot-v2.html
- ESP-IDF source, tag v6.1.1 (Apache-2.0), https://github.com/espressif/esp-idf :
  `components/bootloader_support/src/secure_boot_v2/secure_boot_rsa_signature.c`,
  `secure_boot_ecdsa_signature.c`, `secure_boot_signatures_bootloader.c`,
  `secure_boot_signatures_app.c`; `components/bootloader_support/include/esp_secure_boot.h`;
  `components/esp_rom/esp32s3/include/esp32s3/rom/{secure_boot.h,rsa_pss.h}`;
  `components/esp_rom/esp32c6/include/esp32c6/rom/{secure_boot.h,ecdsa.h}`;
  `components/esp_rom/include/esp_rom_crc.h`; `components/mbedtls/port/bignum/esp_bignum.c`.
- RFC 8017 (PKCS #1 v2.2) §8.1, §9.1, Appendix B.2.1 (MGF1); SEC 1 v2 §2.3.3 (uncompressed points).
- PSA Certified Crypto API 1.1, `PSA_ALG_RSA_PSS`:
  https://arm-software.github.io/psa-api/crypto/1.1/api/ops/sign.html
- CRC RevEng catalogue, CRC-32/ISO-HDLC: https://reveng.sourceforge.io/crc-catalogue/17plus.htm#crc.cat.crc-32-iso-hdlc
- RustSec RUSTSEC-2023-0071: https://rustsec.org/advisories/RUSTSEC-2023-0071.html
- GPL-licensed esptool/espsecure was **not** consulted.
