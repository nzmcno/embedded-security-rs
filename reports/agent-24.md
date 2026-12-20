# Report agent-24 — nvs-inspect

Date: 2026-12-19/20. Phase: authoring only. Nothing was compiled, run or tested. No git operations.

## Decision

| Capability | Decision | Output |
|---|---|---|
| nvs-inspect | CREATE `embedded-sec-nvs-inspect` | crate + `specifications/nvs-inspect.md` + `tasks/nvs-inspect.md` |

## Research evidence (2026-12-19)

- ESP-IDF docs (ESP32-S3, stable = v6.1.1): NVS Internals (page/header/bitmap/entry layouts, states,
  version byte, namespaces, blob index/data) and NVS Encryption (XTS-AES per 32-byte entry; header and
  bitmap stay plaintext; `nvs_keys` layout).
- ESP-IDF v6.1.1 Apache-2.0 sources read for facts: `nvs_constants.h` (state words 0xFFFFFFFF/FE/FC/F8/F0,
  entry states, version 0xFE), `nvs_types.hpp/.cpp` (entry struct, CRC ranges, `checkHeaderConsistency`
  rules), `nvs_page.cpp` (header CRC over bytes 4..28, uninitialized-page erase check, version rule,
  load/stepping behaviour), `compressed_enum_table.hpp` (bitmap bit order), `nvs.h`/`nvs_handle.hpp`
  (type codes incl. float 0x24 / double 0x28), `nvs_api.cpp` (`nvs_keys` CRC), `esp_rom_crc.h` (seed and
  result inversion), `nvs_parser.py` (`zlib.crc32(data, 0xFFFFFFFF)`), `nvs_check.py` (check list).
- CRC variant determined: `esp_rom_crc32_le(seed)` = `!update(!seed)`; NVS seed 0xFFFFFFFF → register
  init 0, output inverted. Not plain ISO-HDLC. Crate exposes the ROM semantics; ISO-HDLC check value
  0xCBF43926 tests the engine with seed 0.
- Wi-Fi key names from ESP-IDF v6.1.1 `esp_wifi/test_apps/wifi_nvs_config/nvs_data.csv`: namespace
  `nvs.net80211`, keys `sta.ssid`, `sta.pswd`, `ap.ssid`, `ap.passwd`, `ap.authmode`.
- Rust crates: `esp-nvs` 0.6.3 (MIT OR Apache-2.0; edition 2024, alloc, `unsafe`, read/write driver,
  migrates blobs on open); `esp-nvs-partition-tool` 0.2.3 (std, MSRV 1.87); others unrelated. No
  `no_std` read-only auditor found (negative search is not proof of absence).

## Design highlights

- Values never exposed: `Item` holds metadata only; data CRCs verified internally (`data_crc_ok`
  boolean only); `EntryRecord::Unverified` carries only a location, so ciphertext/payload bytes never
  surface as keys, types or sizes; the only decoded value is a namespace-table index.
- Encryption posture inferred from what verifies (`Plaintext`, `EntriesUnverifiable`, `NoValidPages`,
  `Erased`, `NoWrittenEntries`); per-entry CRC findings only when the partition is plaintext.
- Cross-item checks (undefined namespace, duplicates in active/full pages, orphan/missing/size blobs,
  sensitive keys) over a caller `&mut [ItemRef]` scratch; bounded by `max_pages` (default 64).
- `KeyRedaction` (`Full`, `LengthOnly`, `Hidden`) for keys in Display output.
- `assess_key_partition` classifies a supplied `nvs_keys` dump without copying keys.

## Static self-review (fixes made during review)

1. `PageHeader::decode` signature used a private const in a public signature → literal `[u8; 32]`.
2. Page Debug test asserted absence of "81", which could legitimately appear in decimal CRC values → removed.
3. Robustness property compared list and report severities even when findings were dropped → made
   conditional on `dropped() == 0`.
4. Sensitive-key check would have reported a Wi-Fi blob twice (index and data chunk) → blob data chunks
   excluded from rule matching.
5. Data CRC and stored data-CRC are never kept in public structs (CRC of short secret = guessing oracle).
6. Entries with a failing header CRC initially would have exposed namespace/type/span bytes (possibly
   payload bytes) → replaced by `EntryRecord::Unverified { location }`.

Checked by reading: `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`; no
`unwrap`/`expect`/panics/slice indexing in library code outside `#[cfg(test)]` (all reads via
`get`/`array_at`/`checked_*`; `as usize` only on a `u8`); MSRV-1.81 APIs only (`split_at_checked` 1.80,
`div_ceil` 1.73, `is_some_and` 1.70, `core::error::Error` 1.81, let-else); no `repeat_n`/let-chains;
every expected finding list in `tests/assess.rs` re-derived by hand against the documented emission order.

## Unresolved issues / assumptions

- Nothing compiled. Highest-risk compiler spots: lifetime unification of
  `builtin.iter().chain(policy.extra_rules.iter())` in `cross_checks`; method resolution of
  `is_some_and` on `&Option<NamespaceSummary>` (relies on `Copy`); `const fn` builders using
  `let mut policy = self`.
- One test (`values_never_appear_in_output`) decodes a payload entry as a header after its head CRC is
  broken; the assertions hold either way, but which findings appear depends on a 2^-32 CRC coincidence.
- Built-in sensitive keys limited to the four verified Wi-Fi keys; PMK-cache keys were not verified.
- Erased (bitmap 00) entries are not inspected although they may hold stale values.
- Behaviour mirrors ESP-IDF v6.1.1; float/double types are invalid in older releases.
