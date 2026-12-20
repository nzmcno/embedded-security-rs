# Report reviewer-27: static review

Date: 2026-12-19. Method: static reading only. Nothing was compiled, formatted, tested or run. Validation remains NOT_RUN.

## crates/embedded-sec-nvs-inspect

Scope: every file in `src/`, `tests/` (incl. `common/mod.rs`), `examples/`, `fuzz/`, `Cargo.toml`, README, `docs/`, THIRD_PARTY_NOTICES, CHANGELOG.

### Format check against ESP-IDF v6.1.1 (Apache-2.0 sources read 2026-12-19)

| Fact | Source | Crate | Status |
|---|---|---|---|
| Page 4096, entry 32, 126 entries, bitmap at 32, data at 64 | `nvs_constants.h` | `page.rs:24-32` | match |
| Header: state u32, seq u32, version u8, reserved[19], CRC u32 at 28. CRC covers `mSeqNumber`..`mCrc32` = bytes 4..28, seed 0xFFFFFFFF | `nvs_page.hpp/.cpp`, `nvs_parser.py` | `page.rs:146-155` | match |
| Page states FFFFFFFF/FE/FC/F8/F0, INVALID 0 | `nvs_constants.h` (PSB bits 1/2/4/8) | `page.rs:57-67` | match |
| Entry states EMPTY 3, WRITTEN 2, ERASED 0, ILLEGAL 1. 16 per LE u32 word, LSB first | `nvs_constants.h`, `nvs_parser.py` | `page.rs:181-262` | match |
| Version 0xFE current, 0xFF v1, `< 0xFE` gives `NEW_VERSION_FOUND` | `nvs_constants.h`, `nvs_page.cpp` | `page.rs:106-112` | match |
| Item layout ns/type/span/chunk/crc/key[16]/data[8]. CRC over 0..4 + key + data, chained | `nvs_types.hpp/.cpp`, `nvs_parser.py` | `item.rs:362-364` | match |
| Types 01/11/02/12/04/14/08/18, FLOAT 0x24, DOUBLE 0x28, SZ 0x21, BLOB 0x41, BLOB_DATA 0x42, BLOB_IDX 0x48, ANY 0xFF | `nvs.h`, `nvs_handle.hpp` | `item.rs:94-112` | match |
| `checkHeaderConsistency` order and rules (FLOAT/DOUBLE span 1; blob index span 1, `CHUNK_ANY`, max 127*125*32; variable-length rules: chunk, size, span, span-from-size) | `nvs_types.cpp` | `item.rs:429-471` | match |
| UNINITIALIZED page: full-sector erase check, no CRC check | `nvs_page.cpp` | `assess.rs:385-394` | match |
| Wi-Fi keys `sta.ssid`, `sta.pswd`, `ap.ssid`, `ap.passwd` in `nvs.net80211` | `wifi_nvs_config/nvs_data.csv` | `assess.rs:47-52` | match |

CRC semantics: the general note in `esp_rom_crc.h` says the ROM CRC functions apply `~` at entry and exit, so `crc32_le(c, d) = ~update(~c, d)`. zlib's `crc32(d, v)` is the same function. Two calls agree:

- NVS calls `esp_rom_crc32_le(0xFFFFFFFF, ..)`.
- The host tool calls `zlib.crc32(.., 0xFFFFFFFF)`.

In both, the register starts at 0 and the output is inverted. `crc32_le` (`crc.rs:25-36`) reproduces this, and chaining holds algebraically. Checks re-derived by hand:

- `crc32_le(0, "123456789") = 0xCBF43926`.
- `nvs_crc32([0x01]) = !0x77073096 = 0x88F8CF69`, computed through all 8 shift steps.
- `crc32_le(0, [0x00]) = 0xD202EF8D`.

### Compile review: no definite errors found

- `assess.rs:670`, `builtin.iter().chain(policy.extra_rules.iter())`: `SensitiveKeyRule<'r>` holds only `&'r str`, so it is covariant. `BUILTIN_SENSITIVE_KEYS: &'static [Rule<'static>]` coerces to `&[Rule<'r>]` at the annotated `let`. The `slice::Iter` item lifetimes then unify by subtyping. OK.
- `is_some_and` is called on owned `Option`s at `page.rs:154`, `page.rs:299`, `assess.rs:529` and `assess.rs:639`. The one exception is `summary.rs:180`, where it is called on `&Option<NamespaceSummary>`. That compiles because `NamespaceSummary: Copy` (all fields are Copy). It was not changed; `.as_ref().is_some_and(..)` would be the robust form if the type ever loses `Copy`.
- `const fn` builders (`assess.rs:68-98`) take a by-value `Copy` self with no drop glue and mutate a local, which is allowed. `&[]` in `AuditPolicy::new` is promoted.
- `[None; N]` in `FindingList::new` and `Summary::new` is fine because both element types are `Copy`.
- Library code uses these APIs, all stable at MSRV 1.81:
  - `split_at_checked` (1.80)
  - `div_ceil` (1.73)
  - `then_some`
  - `core::error::Error` (1.81)
  - `TryFrom<&[u8]> for &[u8; N]`
- Borrow checking: NLL accepts the `Summary::slot_mut`/`add` borrows, the reborrow returned from `Page::entry_raw` and the closure captures in tests.
- Integration tests use only re-exported items. Constructing variants of `#[non_exhaustive]` enums and reading fields of `#[non_exhaustive]` structs from another crate is allowed.
- The lib.rs and README examples are `ignore`. The example's `u8 & !(0b11 << usize)` infers `u8`.

### Panics and bounds

The library has no input-derived indexing and no `unwrap` or `expect`. Every offset uses `get` or `checked_*`, and counters saturate. Loops are bounded:

- 126 records per page
- `max_pages`
- `scratch.len()`
- chunk count ≤ 255

The cross-check cost is O(n²) × (up to 255 per blob index, plus one namespace scan per key-matching rule). That was documented as plain O(n²), so the docs were corrected.

### Value non-disclosure

No public field, accessor, `Debug` or `Display` carries value bytes, entry CRCs or payload CRCs. The only values exposed are:

- `data_crc_ok: Option<bool>`
- sizes and blob-index metadata
- the namespace index of namespace-table entries

`entry_raw` and `payload` are `pub(crate)`. `Unverified` carries a location only. `Page` and `Partition` `Debug` print only the index, header and page count. `KeyRedaction::{Full, LengthOnly, Hidden}` render as documented (`key.rs:148-156`), and `Finding::display` routes every key through it. Plain `Debug`/`Display` print keys in full, as documented.

### Test expectations

All `tests/assess.rs` finding lists were re-derived in emission order, as were the `tests/summary.rs` counts, the `tests/parse.rs` layout checks (bitmap 0xFA, header bytes, spans 2/3/1/126, entry indexes) and the unit-test derivations (bitmap 0xD2/0xF3, consistency boundaries at entries 124/125, `MAX_BLOB_SIZE` 508000, escaping `a\x22\xff`). All are correct.

### Changes made

- `src/crc.rs`: added unit test `single_byte_hand_derivations` (values derived above).
- `src/assess.rs` (doc comment), `README.md`, `docs/design.md`: the cross-check cost now includes the factors for blob chunk count and rule matches.
- `CHANGELOG.md`: added a review entry.
- `docs/validation.md`: added a "Static review (independent)" section.

### Open issues (no change)

1. `page.rs:368-374`: after an inconsistent variable-length header, the iterator steps by 1, as ESP-IDF effectively does. A following payload entry marked written that happens to verify (2^-32, or crafted) would be decoded, and its bytes would show as a key. This is a residual path, Low.
2. `assess.rs:276`: `EmptyEntryNotErased` is stricter than ESP-IDF. ESP-IDF checks only the first word of the first empty entry on ACTIVE pages, while the crate checks all bytes of every empty entry.
3. ESP-IDF checks the version before the state switch, so a CRC-valid CORRUPT or undefined-state page with version < 0xFE also aborts the mount. The crate reports only the state finding for such pages.
4. The item docs say float/double were "added in ESP-IDF v6.x". They are present in v6.1.1, but the first release that has them was not verified.

Compile confidence (estimate, not a compilation result): **high**.
