# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
# Host tests, every feature combination
cargo test                                   # default: rsa
cargo test --all-features                    # rsa + ecdsa
cargo test --no-default-features             # structural only
cargo test --no-default-features --features ecdsa
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --all-features --no-deps

# MSRV: the resolver must not pick zeroize 1.9 or other 1.85+ crates
cargo +1.81 check --all-features
cargo tree --all-features -e normal          # confirm rsa 0.9.10, p256 0.13.2, sha2 0.10, zeroize 1.8.x

# Targets
cargo build --no-default-features --features ecdsa --target thumbv7em-none-eabihf
cargo build --target thumbv7em-none-eabihf   # rsa needs a global allocator only when linked into a binary
cargo +esp build --target xtensa-esp32s3-none-elf -Zbuild-std=core,alloc

# Fuzzing (nightly)
cd fuzz && cargo +nightly fuzz run verify_block -- -max_total_time=600

# Advisories / licenses
cargo audit       # expected: RUSTSEC-2023-0071 for rsa 0.9.x (private-key only; see SECURITY.md)
cargo deny check licenses
```

## Hardware / real-image validation plan

1. Sign a test application with a throw-away RSA-3072 key using Espressif's official tooling,
   extract the image content and signature sector, and check `verify_image` returns `Ok` with
   default options **and** with `check_rsa_precomputed = true` (confirms N/signature/R byte order
   and the `R`/`M'` convention).
2. Compare `key_digest` with the digest Espressif's tooling prints for the same key.
3. Repeat with an ECDSA P-256 key for an ESP32-C6 target (`--features ecdsa`).
4. On an ESP32-S3 with a heap allocator: measure stack high-water mark and heap peak of one
   RSA verification and the time per verification; record in README as measurements.
5. Negative: flip a byte in the image, in the signature, and in each block field; expect the
   documented errors.

## Authored tests

- `src/*.rs` unit tests: CRC check value; layout offsets and field extraction (RSA, ECDSA);
  magic/CRC/version order; byte reversal; assembler byte order and CRC; SHA-256 FIPS 180-2 "abc";
  streaming == one-shot; constant-time helper semantics; alignment policy; option defaults;
  digest mismatch before key checks; modulus bit length; even modulus rejection; `M'`/`R`
  definitions (hand-derived for N = 2^3072 − 1); ECDSA off-curve point; sector edge cases;
  `Display` strings.
- `tests/wycheproof_rsa_pss.rs` (feature `rsa`): 5 valid + 6 invalid Wycheproof RSA-PSS-3072
  vectors through the big-endian path and through assembled ESP blocks (with consistent `R`/`M'`);
  `verify_image` and `ImageHasher` paths; un-reversed storage rejected; stored-digest mismatch;
  precomputed checks; exponent policy; key digest = SHA-256(36..812); eFuse 32/16-byte comparison;
  trusted-slot selection.
- `tests/wycheproof_ecdsa_p256.rs` (feature `ecdsa`): 3 valid + 3 invalid Wycheproof P-256
  vectors through both paths; key digest = SHA-256(36..101); P-192 curve rejected; byte order.
- `tests/structural.rs`: magic, erased slot, CRC over covered bytes, padding ignored, version,
  curve, feature-disabled schemes, digest-before-RSA, modulus boundaries, alignment-first,
  eFuse digest lengths, sector length boundaries.
- `tests/properties.rs` (proptest, 64 cases): arbitrary blocks/sectors/images/options never panic;
  sealed random blocks only fail after the structural stage; assembled blocks round-trip; any
  single-byte change in 0..1200 is rejected.
- `fuzz/fuzz_targets/verify_block.rs`: arbitrary bytes as block + image and as a sector.

## Static review (independent)

Reviewer: reviewer-24. Date: 2026-12-19. Static reading only. No cargo, rustc, tests, examples or
scripts were run, so Validation stays **NOT_RUN**. The compile confidence below is an estimate.

Checked:

- Every file in `src/`, `tests/`, `examples/`, `fuzz/`, plus `Cargo.toml`, the README and
  `docs/`. Checked imports, paths, types, lifetimes, cfg combinations (`rsa` and `ecdsa` on or
  off), and MSRV 1.81 APIs: `first_chunk`, `last_chunk` and `split_first_chunk` (1.77),
  `core::error::Error` (1.81) and let-else. The late-bound lifetime in `layout::field::<N>` is
  fine, because only the const argument is given explicitly.
- `rsa` 0.9.10, read from the upstream source at tag v0.9.10:
  - The crate root re-exports `BigUint` and `signature`.
  - `pss::VerifyingKey::<D>::new_with_salt_len` exists.
  - `PrehashVerifier<Signature>` is implemented for `D: Digest + FixedOutputReset`. It calls
    `verify_digest`, which rejects `sig >= n` and `sig_len != size`.
  - `emsa_pss_verify_salt` enforces the given salt length exactly: zero padding, then `0x01` at
    `em_len - h_len - s_len - 2`. It does not auto-detect. So salt 32 is enforced.
  - `pss::Signature: TryFrom<&[u8]>` cannot fail.
  - `RsaPublicKey::new` rejects `n.bits() > 4096`, `e >= n`, an even `n`, an even `e` and
    `e < 2`.
  - `alloc` is unconditional, so `default-features = false` needs no extra feature.
  - `num-bigint-dig` 0.8.6 has `Shl<usize>`, `&BigUint % &BigUint`, `from_bytes_be` and
    `to_bytes_be`.
- `p256` 0.13.2 and `ecdsa` 0.16.9:
  - `p256::ecdsa` re-exports `signature`. `VerifyingKey` is gated on the `ecdsa` feature, which
    implies `arithmetic`, `verifying` and `sha256`.
  - `from_sec1_bytes`, `Signature::from_slice` and `from_scalars` exist. `from_scalars`
    rejects a zero `r` or `s`.
  - `PrehashVerifier` uses `bits2field`. No low-S rule is visible.
  - `generic-array` 0.14.7 has `From<GenericArray<T, U32>> for [T; 32]`.
- ESP-IDF v6.1.1 sources, read through the fetch tool:
  - `secure_boot_rsa_signature.c`: N is reversed from LE to BE, `e` is a native `uint32_t`, the
    signature is reversed, the algorithm is `PSA_ALG_RSA_PSS(SHA_256)` (not `ANY_SALT`) over the
    32-byte image digest, and `rinv`/`mdash` are not used.
  - `secure_boot_ecdsa_signature.c`: X, Y, r and s are each reversed, the input is
    `04||X||Y`, and there is no low-S check.
  - `secure_boot_signatures_app.c`: the check order is magic and CRC, then version, then curve.
    The key digest is `sizeof(block.key)` for RSA and `sizeof(block.ecdsa.key)` for ECDSA. The
    slot loop skips invalid and untrusted blocks and stops at the first success. The image is
    hashed with `ALIGN_UP(len, 4096)`.
  - `esp_secure_boot.h`: `ESP_SECURE_BOOT_V2_RSA = 2` and `ESP_SECURE_BOOT_V2_ECDSA = 3`.
  - `esp32c6/rom/secure_boot.h`: the packed ECDSA struct is curve_id, then `point[64]` (X then
    Y), then `signature[64]` (r then s), then `padding[1031]`.

  All offsets in `src/layout.rs` agree with these sources.
- Wycheproof at commit cb2308fa:
  - RSA tcIds 1, 2, 7, 8, 62, 67, 71, 73, 99, 102 and 108: comment, msg, result, and the first
    and last 64 hex characters of each signature match. The group has sLen 32, SHA-256 and MGF1
    SHA-256. None of the cases is "acceptable".
  - P1363 ECDSA tcIds 1, 4, 12, 19, 61 and 62: the full signatures, msg and results match, and
    the key wx/wy match. The tests decode P1363 `r||s` with `from_slice`, which is correct for
    this file.
  - Every hex line is 64 characters (156 lines).
- Recomputed by hand: CRC check value, SHA-256("abc"), `bit_length_be` cases, 3066/3071/3064
  bits, the Newton inverse and `M'`/`R` for N = 2^3072 − 1, and the check order in every test.

Fixes:

- `tests/common/wycheproof.rs` header and `THIRD_PARTY_NOTICES.md`: they said only the RSA
  modulus lost its leading `00`. The P-256 `wy` (`00c778…`) also had its `00` dropped. Both now
  say so.

Open:

- The `R`/`M'` convention and the `R` byte order are still unconfirmed against a real signed
  image. The default stays off.
- The ECDSA `key_digest` assumes the ESP32-C6/H2 65-byte packed key. Chips whose ROM header
  has a P-384 layout may use a different `sizeof(ecdsa.key)`. This is unverified, and P-384 is
  out of scope.
- The ESP-IDF line citations (for example `esp32c6/rom/secure_boot.h` L89–107) may be off by a
  few lines. The fetch tool reported the struct at about L93–109.
- The proptest dev-dependency is built with `default-features = false, features = ["std"]`, so
  `bit-set` is off. Coordinator follow-up (source reading, proptest 1.12.0): `bit_set` is
  referenced only from `src/lib.rs` (`#[cfg(feature = "bit-set")] extern crate bit_set;`) and
  `src/bits.rs`; `src/collection.rs` does not use it, so `collection::vec` is available
  without the feature. Not compiled.
- Transitive MSRV is unresolved without a lockfile (`der`, `pkcs1`, `spki`, `num-bigint-dig`,
  `libm`). Run `cargo +1.81 check` and `cargo tree`.
