# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| sha2 | optional (`sha2` feature) and dev | 0.10.9, `default-features = false` | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.10.9 read on docs.rs |
| digest (transitive via sha2) | transitive | 0.10.7 | MIT OR Apache-2.0 | https://github.com/RustCrypto/traits | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.10.7 read on docs.rs |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

Specifications consulted (cited, not copied; layout facts paraphrased):

- Espressif, ESP-IDF Programming Guide, "App Image Format" (ESP32-S3, stable):
  https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/system/app_image_format.html
- ESP-IDF `components/bootloader_support/include/esp_app_format.h` (Apache-2.0,
  Copyright Espressif Systems (Shanghai) CO LTD), master, read 2026-12-19.
- ESP-IDF `components/esp_app_format/include/esp_app_desc.h` (Apache-2.0), master.
- ESP-IDF `components/bootloader_support/src/esp_image_format.c` (Apache-2.0),
  release/v5.3: checksum seed, 16-byte checksum block, hash coverage, "not loaded"
  addresses below 0x10000000, segment length multiple of 4.
- ESP-IDF `components/soc/esp32s3/include/soc/soc.h` (Apache-2.0), release/v5.3:
  ESP32-S3 memory region bounds.

No code from esptool (GPL-2.0) was consulted or copied.

## Expected transitive set (unresolved until `cargo tree` is run)

Added by followup-02 on 2026-12-19. Sources: the crates.io API. `/api/v1/crates/<name>/versions`
gave the per-version `license` and `rust_version` fields. `/api/v1/crates/<name>/<version>/dependencies`
gave the dependency edges and features. This is the **expected** set, derived from published
manifests for `sha2` 0.10.9 with `default-features = false`. It is not a resolved lock file and stays **unresolved until**
`cargo tree -e normal,build --features sha2` is run (NOT_RUN). The SPDX values below are crates.io metadata.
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
| cpufeatures | `^0.2` (latest 0.2.x: 0.2.17; 0.3.x declares 1.85 but is outside the requirement) | MIT OR Apache-2.0 | none (0.2.17) | only for `target_arch` x86, x86_64 or aarch64 (host builds); not pulled for xtensa, riscv32 or thumbv7em |
| libc | `^0.2.155` via cpufeatures 0.2.17 (latest 0.2.191) | MIT OR Apache-2.0 | 1.65 (0.2.191) | only on aarch64 Linux/Android/Apple and loongarch64 Linux hosts |

Not expected with these features: `subtle` (digest feature `mac` is off), `const-oid`, `blobby`,
`rand_core`, `sha2-asm` (sha2 `asm` is off), and `serde`/`zeroize` (generic-array optional features
are off). Binary distributions must keep the MIT copyright notice of each crate above. That includes
`generic-array`, which is MIT only. The fuzz crate (`fuzz/`, libfuzzer-sys) also pulls `arbitrary`,
`cc` and the crates `cc` needs to build. Those are not linked into this library and are not listed
here.
