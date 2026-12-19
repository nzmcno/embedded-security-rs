# reviewer-09 — independent static review (2026-12-19)

Scope: `crates/embedded-sec-firmware-metadata`, `crates/embedded-sec-partition-inspect`,
`crates/embedded-sec-artifact-digest`.
Method: I read every file. I did not run cargo, rustc, tests, examples or scripts, and I ran no
state-changing git commands. Confidence ratings are reviewer estimates, not compilation results.
Validation remains NOT_RUN.

Sources used: local registry sources (`sha2-0.10.9`, `digest-0.10.7`, `subtle-2.6.1`,
`generic-array-0.14.7`, `proptest-1.12.0`). I also fetched the ESP-IDF "App Image Format" page
(stable, ESP32-S3) and the master `esp_app_format.h` and `esp_app_desc.h`.

## embedded-sec-firmware-metadata

Files reviewed: `src/{lib,error,header,image,app_desc,region,finding,assess}.rs`,
`tests/{parse,assess,robustness}.rs`, `tests/common/mod.rs`, `examples/inspect_image.rs`,
`fuzz/Cargo.toml`, `fuzz/fuzz_targets/parse_image.rs`, Cargo.toml, README, THIRD_PARTY_NOTICES,
`docs/{design,validation}.md`.

Format verification (all match the fetched spec and headers):
- `src/header.rs:354-378`: this is the 24-byte `esp_image_header_t`. Byte 3 holds `spi_speed` in the low nibble and `spi_size` in the high nibble (GCC LSB-first bitfields). `chip_id` is u16 at offset 12, and `min/max_chip_rev_full` sit at offsets 15 and 17. `hash_appended` is at offset 23.
- `src/header.rs:75-91`: every `esp_chip_id_t` value from master is present, including S31 = 0x0020. The SPI mode, speed and size enums also match.
- `src/app_desc.rs:182-207`: the 256-byte `esp_app_desc_t` with magic 0xABCD5432. `spi_flash_mode` at 181 exists in master.
- `src/image.rs:161-166`: the checksum goes at the smallest position ≥ the end of segment data that is ≡ 15 (mod 16). The image is padded to a 16-byte boundary and the checksum is its last byte. The seed is 0xEF, XORed with all segment data bytes. The SHA-256 covers `[0, hashed_len)`. I hand-checked offsets 24, 36, 47 and 48, and the 0xEB KAT.

| Location | Issue | Status |
|---|---|---|
| — | No definite compile or logic error found | — |
| `src/app_desc.rs:171` | `spi_flash_mode` is reserved (0) in older IDF images, so 0 there can't be told apart from QIO | Open (documented in validation.md) |
| THIRD_PARTY_NOTICES | Transitive RustCrypto crates other than `digest` are not listed | Open |
| README | RAM estimates are unmeasured | Open |

Compile checks performed with no problems found:
- `first_chunk` (stable 1.77).
- `[None; N]` with `Finding: Copy`.
- `const fn` builders that assign to `mut self` fields.
- `u8 ^ &u8` in the fold.
- `Option::map_or(.., AppDescriptor::parse)`.
- sha2 `Digest::digest(..).as_slice()` and `.into()` to `[u8; 32]` (generic-array 0.14.7).
- Closure captures in `run`/`exercise`.
- Integration tests use only the public API.

Test intent: I re-derived every expected `Vec<Finding>` in `tests/assess.rs` and every truncation offset in `tests/parse.rs`. For the typical image, data ends at 400, the checksum is at 415, and the hash spans 416..448.

## embedded-sec-partition-inspect

Files reviewed: `src/{lib,error,types,entry,table,finding,inspect}.rs`,
`tests/{parse,inspect,robustness}.rs`, `tests/common/mod.rs`, `examples/inspect_table.rs`, fuzz
crate, Cargo.toml, README, THIRD_PARTY_NOTICES, `docs/{design,validation}.md`.

Format verification:
- `src/entry.rs:139-155`: a 32-byte entry. The magic is 0x50AA little-endian (bytes AA 50). Offset and size are u32 LE. The label is 16 bytes at 12, and flags are a u32 at 28 (bit 0 encrypted, bit 1 readonly).
- `src/table.rs:72-115`: the MD5 record is magic 0xEBEB plus 14 bytes of 0xFF, with the digest at 16..32 over `slot*32` preceding bytes. The end marker is four bytes of 0xFF. The table has 96 slots, with at most 95 entries plus the terminator.
- md-5 0.10: `md5::{Digest, Md5}`, `Md5::digest`. The feature `md5 = ["dep:md-5"]` is valid.

| Location | Issue | Status |
|---|---|---|
| — | No definite compile or logic error found | — |
| THIRD_PARTY_NOTICES | md-5 0.10.6 source is not in the local registry, and docs.rs was not re-fetched in this review | Open (API from md-5 0.10 / `digest` 0.10.7 trait) |
| `src/types.rs` | Newer master subtypes (TEE) decode as `Unknown` with an Info finding | Open (documented) |

Compile checks performed with no problems found:
- Const patterns `ENTRY_MAGIC`/`MD5_MAGIC`.
- `[None; OTA_APP_SLOTS as usize]`.
- Assigning `*seen` inside `match *seen`.
- `<[u8]>::len` passed to `Option::map`.
- `Vec<[u8; 32]>::concat()`.
- `&raw(..)` in `src/entry.rs` tests: no `const`/`mut` follows, so it is not raw-borrow syntax.
- `FusedIterator` for `Entries`.

Test intent: I re-derived every finding vector in `tests/inspect.rs`, including slot numbers, ends and emission order (entry checks → pairs → layout → MD5). The table boundary tests are correct for 0, 31, 95, 96 and 3072 bytes.

## embedded-sec-artifact-digest

Files reviewed: `src/{lib,error,value,hasher,manifest}.rs`,
`tests/{known_answers,manifest,properties}.rs`, `examples/hash_artifacts.rs`, Cargo.toml, README,
THIRD_PARTY_NOTICES, `docs/{design,validation}.md`. There is no fuzz crate; this is documented and justified.

Verification:
- `tests/known_answers.rs:7-10,57-58,69`: I compared every NIST KAT string byte for byte with the brief's values: SHA-256 of "", "abc" and the two-block message; SHA-1 "abc"; SHA-512 "abc". All match.
- `src/hasher.rs`: checked against local sha2 0.10.9 / digest 0.10.7. `use sha2::Digest as _` brings `new/update/finalize/digest` into scope. SHA-1 uses fully qualified `sha2::Digest` calls on the same `digest` 0.10 trait.
- `src/value.rs:133-143`: `subtle` `ConstantTimeEq for [T]` → `Choice` → `bool::from`. This is not gated by the disabled default features (checked in local subtle-2.6.1).

| Location | Issue | Status |
|---|---|---|
| — | No definite compile or logic error found | — |
| THIRD_PARTY_NOTICES | sha1 0.10.6 source is not in the local registry (only 0.11.0) | Open |
| README | `Manifest<N>` ~`N*112` bytes ignores the `Option` tag (likely ~120) | Open (estimate) |

Compile checks performed with no problems found:
- `#[cfg]` on `if let` statements and on struct-literal fields.
- Partial moves in `finalize`.
- The `&'b mut [u8]` → `&'b str` reborrow in `encode_hex`.
- `std::io::Error::new(kind, Error)`.
- `const fn` moving `ArtifactId`, which has no drop glue.
- proptest `any::<[u8; 32]>()` and the regex strategy (`regex-syntax` via proptest `std`).

## Edits made

- No source or test edits. I found no definite errors.
- Appended a "Static review (independent)" section to `docs/validation.md` in all three crates.
