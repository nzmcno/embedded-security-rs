# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| md-5 | optional (`md5` feature) and dev | 0.10.6, `default-features = false` | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | 2026-12-19, crates.io API version metadata (source of 0.10.6 not inspected locally) |
| digest (transitive via md-5) | transitive | ^0.10.7 | MIT OR Apache-2.0 | https://github.com/RustCrypto/traits | 2026-12-19, local `digest-0.10.7/Cargo.toml` |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | UNVERIFIED at exact resolved version |
| libfuzzer-sys | fuzz only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | UNVERIFIED |

API of md-5 0.10.6 (`md5::{Md5, Digest}`, `Md5::digest`) checked on
https://docs.rs/md-5/0.10.6/md5/ and against the `Digest` trait in local
`digest-0.10.7/src/digest.rs`.

Specifications consulted (cited, not copied; facts paraphrased):

- Espressif, ESP-IDF Programming Guide, "Partition Tables" (ESP32-S3, stable):
  https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-guides/partition-tables.html
- ESP-IDF `components/partition_table/gen_esp32part.py` (Apache-2.0, Copyright Espressif
  Systems (Shanghai) CO LTD), release/v5.3: entry struct, magic bytes, MD5 record,
  subtype values, alignment, otadata rules, flags.
- ESP-IDF `components/bootloader_support/src/flash_partitions.c` (Apache-2.0),
  release/v5.3: bootloader acceptance (end marker, single MD5, invalid magic).
