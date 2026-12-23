# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| md-5 | optional (`md5` feature) and dev | 0.10.6, `default-features = false` | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.10.6 read on docs.rs |
| digest (transitive via md-5) | transitive | ^0.10.7 | MIT OR Apache-2.0 | https://github.com/RustCrypto/traits | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.10.7 read on docs.rs |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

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

## Expected transitive set (unresolved until `cargo tree` is run)

Added by followup-02 on 2026-12-19. Sources: the crates.io API. `/api/v1/crates/<name>/versions`
gave the per-version `license` and `rust_version` fields. `/api/v1/crates/<name>/<version>/dependencies`
gave the dependency edges and features. This is the **expected** set, derived from published
manifests for `md-5` 0.10.6 with `default-features = false`. It is not a resolved lock file and stays **unresolved until**
`cargo tree -e normal,build --features md5` is run (NOT_RUN). The SPDX values below are crates.io metadata.
The LICENSE files at the resolved versions were not inspected, so they count as UNVERIFIED under
`standards/licensing.md`. All values are permissive.

| Crate | Requirement (resolved version unknown) | SPDX (crates.io) | Declared `rust-version` | When pulled |
|---|---|---|---|---|
| digest | `^0.10.7` (latest 0.10.x: 0.10.7) | MIT OR Apache-2.0 | none | always (default feature `core-api`, which enables `block-buffer`) |
| block-buffer | `^0.10` via digest `core-api` (latest 0.10.x: 0.10.4) | MIT OR Apache-2.0 | none | always |
| crypto-common | `^0.1.3` via digest (latest 0.1.x: 0.1.7) | MIT OR Apache-2.0 | none | always |
| generic-array | `^0.14` (crypto-common 0.1.7 pins `=0.14.7`; 0.14.9 is the latest 0.14.x) | MIT (MIT only, not dual) | none | always |
| typenum | `^1.12`/`^1.14` (latest 1.20.1) | MIT OR Apache-2.0 | 1.41.0 (1.20.1) | always |
| version_check | `^0.9` build-dependency of generic-array (latest 0.9.5) | MIT/Apache-2.0 (legacy form of MIT OR Apache-2.0) | none | build script only, not linked |
| cfg-if | `^1.0` (latest 1.0.5) | MIT OR Apache-2.0 | 1.32 (1.0.5) | always |

`md-5` 0.10.6 has no `cpufeatures` dependency, so `cpufeatures` and `libc` are not expected here.
Also not expected with these features: `subtle` (digest feature `mac` is off), `const-oid`,
`blobby`, `rand_core`, `md5-asm` (md-5 `asm` is off), and `serde`/`zeroize` (generic-array
optional features are off). Binary distributions must keep the MIT copyright notice of each crate
above. That includes `generic-array`, which is MIT only. The fuzz crate (`fuzz/`, libfuzzer-sys)
also pulls `arbitrary`, `cc` and the crates `cc` needs to build. Those are not linked into this
library and are not listed here.
