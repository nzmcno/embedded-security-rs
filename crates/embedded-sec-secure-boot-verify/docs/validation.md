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
