# Report agent-26 — secure-boot-verify

Date: 2026-12-19. Phase: authoring only. Nothing was compiled, run or tested. No git operations.

## Decision

| Capability | Decision | Output |
|---|---|---|
| secure-boot-verify | WRAP (RustCrypto `rsa` 0.9.10 + optional `p256` 0.13.2, `sha2` 0.10, `subtle` 2.5) | `crates/embedded-sec-secure-boot-verify`, `specifications/secure-boot-verify.md`, `tasks/secure-boot-verify.md` |

## Research evidence

- crates.io API (`rust_version`): rsa 0.9.10 → 1.65 (0.10.0 → 1.87); p256 0.13.2 → 1.65 (0.14.0 → 1.85);
  ecdsa 0.16.9 / elliptic-curve 0.13.8 / crypto-bigint 0.5.5 / sec1 0.7.3 → 1.65; signature 2.2.0 → 1.60;
  num-bigint-dig 0.8.6 → 1.56; pkcs1 0.7.5 → 1.60; pkcs8 0.10.2 / spki 0.7.3 / der 0.7.10 → 1.65;
  zeroize 1.9.x → 1.85 (hence the `<1.9` cap); espsign 0.1.0 → 1.82 (cannot be wrapped at MSRV 1.81).
- API verified by reading crate sources downloaded from static.crates.io (rsa-0.9.10, p256-0.13.2,
  ecdsa-0.16.9, signature-2.2.0, num-bigint-dig-0.8.6): `RsaPublicKey::new` checks; `pss::VerifyingKey::new_with_salt_len`;
  `PrehashVerifier` impl → `verify_digest` rejects `sig ≥ n`, wrong length, wrong hash length, uses exact salt length;
  `pss::Signature: TryFrom<&[u8]>`; `rsa::signature` re-export; `BigUint` `Shl<usize>`, `&a % &b`, `to_bytes_be`;
  p256 `ecdsa::VerifyingKey::from_sec1_bytes`, `Signature::from_slice`, no low-S requirement.
- ESP-IDF v6.1.1 (Apache-2.0) facts with file/line: N LE (`secure_boot_rsa_signature.c` L121–130), e u32 (L132–137),
  signature LE (L166–169), prehashed verify over image digest with `PSA_ALG_RSA_PSS(SHA-256)` (L172–174);
  digest over `ALIGN_UP(len, 4096)` and sector right after (`secure_boot_signatures_bootloader.c` L33–49);
  magic+CRC then version (L63–73); trusted-slot loop (`secure_boot_signatures_app.c` L240–284);
  ECDSA layout (`esp32c6/rom/secure_boot.h` L89–107), curve ids (`esp32c6/rom/ecdsa.h`), LE X/Y/r/s
  (`secure_boot_ecdsa_signature.c` L74–100); ESP32-C2 16-byte eFuse digest (`esp_secure_boot.h` L41–45);
  `M'`/`R` convention (`esp_bignum.c` L97–137). Docs v6.1.1 confirm salt 32, MGF1, SHA-256, key-digest range 36..812.
- PSA Crypto API 1.1: `PSA_ALG_RSA_PSS` verification requires salt length = hash length.
- Wycheproof commit cb2308fa39a7451e03405ef4796d62dc9924d82d (Apache-2.0): RSA-PSS 3072/SHA-256/MGF1-SHA-256/salt 32
  (11 vectors) and ECDSA secp256r1/SHA-256 P1363 (6 vectors) copied verbatim via a text-formatting script.
- RUSTSEC-2023-0071: private-key timing; patched only in rsa ≥ 0.10 (MSRV 1.87). Documented in SECURITY.md.
- Note on agent-23's spec: it cites `components/esp_image_verify/src/secure_boot_v2/...`; at v6.1.1 the file is
  `components/bootloader_support/src/secure_boot_v2/secure_boot_signatures_bootloader.c`. Not edited (not owned).

## Static self-review findings (checked or adjusted during review)

1. Newton iteration for `M'`: confirmed 4 rounds suffice from a 3-bit-correct start (3→6→12→24→48); comment matches code; independent test asserts `N·M' ≡ -1 (mod 2^32)`.
2. `verify_prehashed` scheme gating: used `cfg!(feature)` early returns so the "feature disabled" error precedes the digest
   check, while cfg-gated `verify_rsa`/`verify_ecdsa` stubs keep both builds compiling.
3. `layout` field structs: added `cfg_attr(not(feature = ...), allow(dead_code))` so no-feature builds stay warning-free;
   same for `reversed`.
4. CRC/version order: changed to ESP-IDF order (magic → CRC → version), unlike the sibling crate (version before CRC);
   unit test documents it.
5. Byte-order negative test: derived the exact error for un-reversed N (`RsaModulusSize { bits: 3066 }`, since the
   Wycheproof modulus ends in 0x03) instead of a vague `is_err()`.
6. Example `required-features` reduced to `rsa` (examples always have std).
7. Design doc variant count corrected (18).
8. Checked: no `unwrap`/`expect`/input-derived indexing in library code; constant offsets via `first_chunk`/`get`;
   BigUint `%` only after the 3072-bit check; all public items documented; MSRV-1.81 APIs only
   (`first_chunk`/`last_chunk`/`split_first_chunk` 1.77, let-else, `core::error::Error` 1.81).

## Unresolved issues / assumptions

- Nothing compiled. Highest-risk constructs: generic `field::<N>` with a late-bound lifetime; `PrehashVerifier`
  method resolution on p256 `VerifyingKey` (two impls, disambiguated by argument type); transitive MSRV of
  `smallvec`/`generic-array` (no `rust-version` field) — check with `cargo +1.81 check`.
- `R` is assumed stored little-endian and equal to `2^6144 mod N`; the check is opt-in until confirmed on a real image.
- Default exponent policy 65537 is a policy choice, not a documented ROM rule.
- Stricter than ESP-IDF's app-side verifier: stored-digest mismatch is rejected.
- ECDSA P-192 / P-384, Secure Boot v1, RSA sizes ≠ 3072 out of scope. No real signed image verified yet.
- `cargo audit` will report RUSTSEC-2023-0071 for rsa 0.9.10.
