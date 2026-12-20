# reviewer-25 — independent static review

Date: 2026-12-19. Method: reading only. Nothing was compiled, run or tested. Validation stays NOT_RUN.

## crates/embedded-sec-efuse-posture

### Upstream facts re-verified (ESP-IDF v6.1.1, Apache-2.0)

- `components/efuse/esp32s3/esp_efuse_table.csv`: the fetched file's SHA-256 is `cdbede45a9fa5f21d0948723e27b07f493e437bae3e35ff40148f00b46c248a6`, the same hash recorded in `src/table.rs`.
  - All 29 field rows (word, bit, width) match.
  - All 23 `WrDisBit` values match: 0, 2, 4–13, 15, 16, 18, 19, 23–28, 31.
  - `RD_DIS` bits 32..37 map to `BLOCK_KEY0..5` and bit 38 to `BLOCK_SYS_DATA2`.
  - The mapping (word = offset/32, bit = offset%32; word 0 = `WR_DIS`, words 1..5 = `REPEAT_DATA0..4`) matches the CSV's own numbering exactly.
- `esp32s3/include/esp_efuse_chip.h` `esp_efuse_purpose_t`: values 0..11 and their names match `KeyPurpose`.
- `esp_efuse_api_key.c`:
  - `esp_efuse_write_key` read-protects XTS-AES and HMAC keys. This matches `KeyPurpose::is_secret`.
  - The BLOCK9 XTS quirk matches EFP-018.
  - `esp_efuse_find_purpose` uses the first matching block. The crate does the same.
- `secure_boot.c` `esp_secure_boot_cfg_verify_release_mode` (the non-ESP32 branch) is consistent with EFP-004, 007, 008, 012, 015 and 017. It also skips revoked slots, and so does the crate.
- `flash_encrypt.c` and `soc/esp32s3/.../soc_caps.h`: see fix 1 below.

### Definite errors fixed

1. **Semantic error, security-relevant: the release-mode verdict was wrong** (`src/posture.rs` `Posture::flash_encryption`, around line 231).
   - **Problem:** the crate reported `Release` when DIS_DOWNLOAD_MANUAL_ENCRYPT was set and the counter was locked (counter = 0b111, or WR_DIS bit 4 set).
   - **What ESP-IDF does:** on ESP32-S3, `SOC_EFUSE_DIS_DOWNLOAD_ICACHE` and `SOC_EFUSE_DIS_DOWNLOAD_DCACHE` are both 1. Because of that, `esp_get_flash_encryption_mode` also requires `DIS_DOWNLOAD_ICACHE` and `DIS_DOWNLOAD_DCACHE` before it reports RELEASE. `esp_flash_encryption_cfg_verify_release_mode` checks both bits as well.
   - **Fix:** the rule now includes both cache bits.
   - **Related updates:**
     - Docs for `FlashEncryption`, EFP-002 and EFP-014.
     - The unit test `flash_encryption_modes`, which now covers each of the three download restrictions being missing.
     - `tests/findings.rs::efp014_download_cache_not_disabled`, which now expects `[EFP-002, EFP-014]`.
     - CHANGELOG, `docs/design.md` and `docs/validation.md`.
   - **Fixtures:** the HARDENED fixture already sets both cache bits, so its zero-finding expectation still holds. DEVELOPMENT and the worst-case count of 33 are unchanged.

I found no compile errors.

### Compile-risk items checked (no change needed)

- **Const field table:** `const ESP32S3_BLOCK0_FIELDS: &[FieldDef] = &[FieldDef::new(..), ..]` is fine. The constructor is a private `const fn` whose fields are `Copy` and `&'static str`, and the outer `&` is promoted inside a const initializer.
- **Coercions in tests:** `let cases: [(&[u32], bool); 7] = [(&[], false), ..]` coerces correctly, because tuple and array elements are coercion sites. `assert_codes(.., &[])` and the `Vec == [T; N]` / `Vec == &[T]` comparisons are fine.
- **proptest:** `any::<[u32; 6]>()` works because proptest 1.x implements `Arbitrary` for `[A; N]` with N from 1 to 32. `prop_assert_eq!` moves its operands, but `Findings`, `Posture` and `Block0` are all `Copy`.
- **Derives on `[Finding; 40]`:** Debug, PartialEq, Hash and Copy all work through the const-generic array impls. `Default` is written by hand.
- **MSRV 1.81:** the code uses `is_some_and` (1.70), `core::error::Error` (1.81) and let-else, which appears only in the fuzz target (1.65). Nothing needs a newer compiler.

### Panics and capacity

- The library has no indexing, no unwrap and no expect.
- Shifts are always under 32, and `KeyBlock` indices stay within 0..=5.
- At most 33 findings can be produced: 11 device-level (only 2 of EFP-005/006/007 can fire together), 3 digest-slot and 19 key-block. The capacity is 40.

### Standards

- The error type is `#[non_exhaustive]`, `Copy`, implements Display and `core::error::Error`, and carries no `String` payload.
- `KeyPurpose::Unknown(u8)` is present.
- The README has the experimental notice, and validation.md says NOT_RUN.
- The docs say the crate reports posture only and contain no bypass guidance.

### Open issues

- `specifications/efuse-posture.md` around line 195 is outside this package. It still states the old release-mode rule and should add `DIS_DOWNLOAD_ICACHE ∧ DIS_DOWNLOAD_DCACHE`.

### Compile estimate

High confidence that it would compile. This is an estimate from reading the code, not a compilation result.
