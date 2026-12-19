# followup-02 — resolution of open reviewer items

Date: 2026-12-19. Method: authoring only. I did not run cargo, rustc, tests, examples, scripts or
builds, and I ran no state-changing git commands. Nothing here claims compilation or test
success. Validation stays **NOT_RUN** in every touched crate.

External evidence used:
- crates.io API, read with `curl -A "crate-research/0.1"`:
  - `/api/v1/crates/<name>/versions` for `license`, `rust_version`, `edition` and `yanked` per version.
  - `/api/v1/crates/<name>/<version>/dependencies` for dependency edges, features and targets.
  - `/api/v1/crates/cc/<v>` for `cc` feature maps.
- Modbus Application Protocol Specification V1.1b3 (modbus.org public PDF), §6.8 and §6.8.1, pages 21–24.
- ESP-IDF master `components/esp_app_format/include/esp_app_desc.h` (raw GitHub).

Every touched crate got two additions:
- a `CHANGELOG.md` "## Unreleased" entry, placed above "## 0.1.0 — unreleased";
- a "Follow-up (followup-02)" section in `docs/validation.md`.

## Items

### 1. modbus-observation: FC 8 state-changing sub-functions — FIXED

- `crates/embedded-sec-modbus-observation/src/validate.rs:55`: `STATE_CHANGING_DIAGNOSTICS` is now
  `[0x0001, 0x0003, 0x0004, 0x000A, 0x0014]` (`[u16; 5]`; it was `[u16; 4]` without 0x0003).
  - The rustdoc (lines 33-54) has the full §6.8.1 table, re-read from the spec PDF: 0x00 loopback,
    0x01 restart, 0x02 read register, 0x03 change ASCII delimiter, 0x04 listen-only,
    0x05–0x09 reserved, 0x0A clear counters, 0x0B–0x12 "Return … Count", 0x13 reserved,
    0x14 clear overrun, 0x15+ reserved.
  - State-changing: restart, delimiter change, listen-only, clear counters, clear overrun.
  - Reserved codes are not flagged.
- `src/finding.rs`: the `StateChangingDiagnostic` doc now names the delimiter change and links
  the constant.
- `README.md:55`: the findings table now lists 0x03.
- Tests, all authored and none run:
  - `src/validate.rs:726+`: `state_changing_diagnostics_match_spec_table`,
    `read_only_and_reserved_diagnostics_not_listed`,
    `change_ascii_delimiter_sub_function_extracted`.
  - `tests/observe_tcp.rs:117,135,151`: `diagnostics_change_ascii_delimiter_is_state_changing`,
    `every_state_changing_sub_function_is_reported`,
    `diagnostics_counter_reads_are_not_state_changing`.
- Residual: the array length change is a public type change. It is acceptable because the crate
  is unpublished 0.1.0, and it is noted in the CHANGELOG. `specifications/modbus-observation.md`
  (not owned by me) may still list the old four codes.

### 2. can-observation: `embedded-can` / `nb` rust-version vs MSRV 1.81 — FIXED (documentation; no pin needed)

- crates.io API results:
  - `embedded-can` 0.4.0 and 0.4.1: no `rust_version`, edition 2018, MIT OR Apache-2.0.
  - `nb` 1.0.0: no `rust_version`.
  - `nb` 1.1.0: `rust_version` 1.60, edition 2018, optional `defmt` (not enabled by embedded-can).
- Nothing in the allowed ranges declares more than 1.81, so `embedded-can = "0.4"` stays as is.
- Where recorded:
  - `crates/embedded-sec-can-observation/README.md:100`: "Dependency MSRV note".
  - `docs/design.md:63`: under "Dependencies and features".
  - `THIRD_PARTY_NOTICES.md`: rows 5-6.
- Residual: a missing `rust-version` does not prove the crate builds. Run
  `cargo +1.81 check --features embedded-can`.

### 3. firmware-metadata / partition-inspect / artifact-digest — FIXED

- `THIRD_PARTY_NOTICES.md`: each crate has a new section, "Expected transitive set (unresolved
  until `cargo tree` is run)":
  - firmware-metadata at line 25, partition-inspect at line 24, artifact-digest at line 27.
  - Licenses and declared `rust-version` come from the crates.io API:
    - digest 0.10.7: MIT OR Apache-2.0, none declared.
    - block-buffer 0.10.4: MIT OR Apache-2.0, none.
    - crypto-common 0.1.7: MIT OR Apache-2.0, none. It pins `generic-array =0.14.7`.
    - generic-array 0.14.7/0.14.9: **MIT only**, none.
    - typenum 1.20.1: MIT OR Apache-2.0, 1.41.0.
    - cfg-if 1.0.5: MIT OR Apache-2.0, 1.32.
    - version_check 0.9.5: `MIT/Apache-2.0`, none, build-only.
    - cpufeatures 0.2.17: MIT OR Apache-2.0, none. Pulled only for x86, x86_64 and aarch64 by
      sha2/sha1. md-5 0.10.6 has no such edge.
    - libc 0.2.191: MIT OR Apache-2.0, 1.65. Pulled by cpufeatures only on aarch64
      Linux/Android/Apple and loongarch64 Linux.
  - Not expected: `subtle` through `digest` (feature `mac` is off), const-oid, blobby, rand_core,
    the `*-asm` crates, and serde/zeroize through generic-array.
- `crates/embedded-sec-artifact-digest/README.md:58`: the `Manifest<N>` figure is now
  `N * (112..=120)` bytes plus one `usize`.
  - Derivation: fields total 65 + 8 + 32 = 105 bytes. The entry is padded to 112 (8-byte u64) or
    108 (4-byte u64). There is no niche, so the `Option` tag gives 120 or 112.
  - This is an unmeasured estimate.
- `crates/embedded-sec-firmware-metadata/src/app_desc.rs:172-183`: the `spi_flash_mode` field docs
  now say:
  - the byte is the raw `CONFIG_ESPTOOLPY_FLASHMODE_VAL`, per master `esp_app_desc.h`;
  - it is not decoded into `SpiMode`;
  - a 0 is ambiguous on older IDF images;
  - cross-check `idf_ver` or `ImageHeader::spi_mode`.
  It is a public field, not an accessor method.
- Test `spi_flash_mode_is_raw_byte_181` added at line 273. `decodes_fields` now also asserts the
  zero default.
- Residual:
  - The fuzz crates of firmware-metadata and partition-inspect also pull `arbitrary`/`cc`
    through libfuzzer-sys. Only a pointer sentence was added. The table exists only in
    pcapng-stream (item 6).
  - The resolved versions are unknown until `cargo tree` runs.
  - The ESP-IDF release that first wrote byte 181 was not determined.

### 4. service-inventory: redacted serde path — FIXED

- `crates/embedded-sec-service-inventory/src/serde_impl.rs`:
  - The module docs (lines 8-16) and comments on the raw `ServiceKey`/`ServiceRecord` impls
    (around line 81) now say these impls emit raw values.
  - The raw impls are unchanged.
- New `pub struct RedactedRecord<'a>` (line 134), re-exported at `src/lib.rs:55` under
  `cfg(feature = "serde")`.
  - API: `new(&rec, ExportOptions)`, `preset(&rec)` (uses `ExportOptions::redacted()`),
    `record()`, `options()`.
  - `Debug` shows the options only.
  - `Serialize` (line 192) reuses `redact_addr`. It emits `key { addr (masked), prefix_len,
    transport, port }`, then `banner` (`None` unless `include_banner`), then `banner_len` and
    `banner_truncated` (no digest), then the remaining raw fields.
- New tests in `tests/serde_redacted.rs` (`#![cfg(feature = "serde")]`).
  - They use a minimal in-test `Serializer`, so no new dev-dependency. It implements
    `collect_str`, which serde_core requires without `alloc`.
  - Cases:
    - the raw impl is still raw;
    - exact preset output;
    - caller IPv4 /16 and IPv6 /32 prefixes;
    - the IPv6 preset at /48;
    - prefix 0 and clamped prefixes;
    - no-redaction options;
    - truncated and absent banners;
    - redacting `Debug`.
- Docs updated: README features row, `docs/design.md` (API and threat model).
- Residual: the test serializer is about 200 lines. If a `serde_json` dev-dependency is later
  approved, the tests could be simplified. `product`/`version` are emitted unredacted, the same as
  in the JSONL exporter.

### 5. dns-observation: `log2_q10` monotonicity test — FIXED (proof plus relaxed and tolerance tests)

- `crates/embedded-sec-dns-observation/src/entropy.rs:21-45`: the `log2_q10` rustdoc now has a
  hand-derived bound, `1024·log2(x) − 1.0451 < log2_q10(x) ≤ 1024·log2(x)` for `x < 2^17`. The
  steps:
  1. The initial shift is exact.
  2. Invariant: `y ∈ [2^16, 2^17)`.
  3. Each floor lowers log2 by less than 2.2014e-5, with at most 2 floors per iteration.
  4. Unrolling gives a weighted error below 0.0451.
- The minimum true step on 1..=255 is 1024·log2(255/254) ≈ 5.80 LSB, so strict monotonicity is
  proven.
- The first doc line now says "floor, or at most one less".
- Tests:
  - `log2_non_powers_are_close` (line 109) checks hand-computed references with tolerance
    `⌊ref⌋−1..=⌊ref⌋`. References: 3 → 1622.962, 5 → 2377.654, 10 → 3401.654, 63 → 6120.735,
    100 → 6803.309, 255 → 8186.218.
  - The brief's 8186.3 was slightly off. The correct value is 8186.218, and the floor is the same.
  - `log2_within_derived_bound_over_label_range` (line 141): checks the bound against
    `f64::log2` for 1..=255. This uses the test-only `std`.
  - `log2_monotonic_over_label_range` (line 153): checks non-strict and strict monotonicity.
- Residual: the `f64::log2` call in a `#![no_std]` crate's `cfg(test)` module relies on
  `extern crate std` being linked under `cfg(test)` (`src/lib.rs:37`). Not compiled.

### 6. pcapng-stream: fuzz-only transitive dependencies — FIXED

- `crates/embedded-sec-pcapng-stream/THIRD_PARTY_NOTICES.md:10`: new table for libfuzzer-sys
  0.4.13, which takes `cc` as a build dependency with feature `parallel`. All entries are
  MIT OR Apache-2.0 per crates.io:

  | Crate | Latest matching | Declared `rust-version` | Scope |
  |---|---|---|---|
  | arbitrary | 1.5.0 | 1.71.0 | always |
  | cc | 1.15.0 | 1.65.0 | build |
  | shlex | 2.0.1 | 1.46.0 | build |
  | find-msvc-tools | 0.1.18 | 1.65.0 | build |
  | jobserver | 0.1.36 | 1.85 | build |
  | libc | 0.2.191 | — | Unix |
  | getrandom | 0.4.4 / 0.3.4 | — | Windows |
  | cfg-if | — | — | Windows |
  | once_cell | 1.21.4 | — | only for older `cc` |

- once_cell evidence: its `parallel` feature edge is present in cc 1.0.99 and 1.1.0, and absent
  in 1.0.90, 1.2.0 and 1.15.0.
- The notes say the fuzz crate is nightly-only, so these MSRVs do not affect the library, and
  that the NCSA notice must be kept if fuzz binaries are distributed.
- Residual: run `cd fuzz && cargo tree -e normal,build`. LICENSE files were not inspected.

## Changed files

- `crates/embedded-sec-modbus-observation/`: `src/validate.rs`, `src/finding.rs`,
  `tests/observe_tcp.rs`, `README.md`, `CHANGELOG.md`, `docs/validation.md`
- `crates/embedded-sec-can-observation/`: `README.md`, `docs/design.md`,
  `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, `docs/validation.md`
- `crates/embedded-sec-firmware-metadata/`: `src/app_desc.rs`, `THIRD_PARTY_NOTICES.md`,
  `CHANGELOG.md`, `docs/validation.md`
- `crates/embedded-sec-partition-inspect/`: `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`,
  `docs/validation.md`
- `crates/embedded-sec-artifact-digest/`: `README.md`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`,
  `docs/validation.md`
- `crates/embedded-sec-service-inventory/`: `src/serde_impl.rs`, `src/lib.rs`,
  `tests/serde_redacted.rs` (new), `README.md`, `docs/design.md`, `CHANGELOG.md`,
  `docs/validation.md`
- `crates/embedded-sec-dns-observation/`: `src/entropy.rs`, `CHANGELOG.md`, `docs/validation.md`
- `crates/embedded-sec-pcapng-stream/`: `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`,
  `docs/validation.md`
- `reports/followup-02.md`

## Static self-review notes

- Modbus:
  - Array type changed consistently. The only users are `observer.rs`
    (`STATE_CHANGING_DIAGNOSTICS.contains`) and the lib.rs re-export. Both are length-agnostic.
  - The new test iterators are all `u16`.
- service-inventory:
  - Every `serialize_field` value is `Serialize`: `Option<&Label>`, `Option<&BoundedText>`,
    `Option<usize>`, `Option<bool>`, `IpAddr` and `Option<u8>`.
  - The test serializer's method signatures follow serde_core 1.0.230 `ser/mod.rs`, read from the
    local registry. `TestError` implements `std::error::Error`, which equals `core::error::Error`
    (serde's `StdError` on rustc 1.81+ without std).
- dns: the bound arithmetic was re-checked. `−log2(1−2^-16) = 2.20137e-5`, and
  `2 × 2.20137e-5 × 1023 = 0.04504`.
- No new dependencies, no `unsafe`, and no new panicking paths in library code.
