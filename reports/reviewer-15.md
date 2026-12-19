# reviewer-15: independent static review (2026-12-19)

Scope: `crates/embedded-sec-report-export`, `crates/embedded-sec-resource-budget`,
`crates/embedded-sec-secure-boot-block`.

Method: I read every file in each crate (src, tests, examples, fuzz, Cargo.toml, README, docs, notices).
- I did not run cargo, rustc, rustfmt, tests, examples, fuzzers or scripts.
- I ran no state-changing git commands.
- Confidence ratings below are reviewer estimates, not compilation results. Validation stays NOT_RUN.

## embedded-sec-report-export

| Location | Issue | Status |
|---|---|---|
| `src/text.rs:128-146, 161-169, 188-196` | Author's concern: closures borrowing `self.out`. Each one is an immediately invoked temporary closure. Under edition 2021 it captures `(*self).out` by unique borrow plus a copied `columns`. The temporary is dropped at the end of the `let`, so the following `self.check(res)` does not conflict. | OK, no change |
| `src/text.rs:84`, `src/text.rs:348,370`, `tests/text.rs:19`, `examples/finding_report.rs:70` | Author's concern: `&[&dyn Display]` array coercions. The argument's expected type `&[&dyn Display]` gives the array expression an element coercion target, so `&"x"`, `&12u32`, `&Scalar::..` and integer literals (fallback `i32`) all coerce. | OK |
| crate-wide | Author's concern: `format_args!` inside `debug_struct`. The crate has no `format_args!` uses (grep). The `Debug` impls pass plain references. | OK |
| `src/cbor.rs:305` | `split_at_mut_checked` is stable since 1.80, so it is within MSRV 1.81. | OK |
| `src/json.rs:136-142, 297-314` | Closures passed to `io`/`scalar_with` take `&mut W`. `write!(o, ..)` resolves to `W::write_fmt`. | OK |
| `tests/cbor_rfc8949.rs` | RFC 8949 Appendix A vectors recomputed by hand. Every requested vector matches: 00, 01, 0a, 17, 1818, 1819, 1864, 1903e8, 1a000f4240, 1b000000e8d4a51000, 1bffffffffffffffff, 20, 29, 3863, 3903e7, f4, f5, f6, 60, 6161, 6449455446, 40, 4401020304, 80, 83010203, a0, a201020304. The extra vectors also match: f7, 62225c, 62c3bc, 63e6b0b4, 8301820203820405, 98 19 01..18 1818 1819, a26161016162820203, 826161a161626163. | OK |
| `src/text.rs:85-88`, `tests/text.rs:21-29`, `src/text.rs:340,349,358,389` | Expected table strings checked character by character (padding, the two-space separator, no padding on the last column, `~` truncation). | OK |
| `tests/properties.rs` | `any::<String>()` in proptest is `\PC*`. It probably produces no control characters, so the sanitising property is weak there. Deterministic tests cover it. | Open (test strength) |
| THIRD_PARTY_NOTICES | `serde_json` licence is UNVERIFIED at an exact version (dev-only). | Open |

Definite errors fixed: 0. Compile confidence (estimate): **high**.

## embedded-sec-resource-budget

| Location | Issue | Status |
|---|---|---|
| `src/registry.rs:71-77` | `const fn new` uses `[""; N]` and `[Counter::new(); N]`. Both operands are `Copy`, so this is valid with a const-generic length. `Default` is implemented by hand, not derived. | OK |
| `src/budget.rs:153` | `#[derive(Debug)]` on `SubBudget<'p, P: Account + ?Sized>` adds a `P: Debug` bound. That is fine. | OK |
| `src/budget.rs:219, 224` | Recursive nesting: `SubBudget<'_, SubBudget<'p, P>>: Account`. | OK |
| `src/registry.rs:147-152` | `impl Iterator + '_` with `.map(Counter::get)` (higher-ranked fn item). | OK |
| `src/rate.rs:43`, `src/budget.rs:283` | `const fn` returning `Result` with early return. | OK |
| `tests/api.rs`, unit tests, doc tests | Recomputed: chain errors `(Ops,6,5)`, `(Ops,1,0)`, `(Bytes,5,4)`; doc test remaining 1; deadline loop 51; bucket 980, 100, 2, 3, 190, `(2^32-1)^2`; 4 exports in 3 s; snapshot strings. | OK |
| README size table | Unmeasured estimates. | Open (already documented) |

Definite errors fixed: 0. Compile confidence (estimate): **high**.

## embedded-sec-secure-boot-block

Layout was checked with WebFetch against the ESP-IDF ESP32-S3 Secure Boot v2 page on 2026-12-19.

| Field | Offset | Size |
|---|---|---|
| magic `0xE7` | 0 | 1 |
| version `0x02` | 1 | 1 |
| reserved | 2 | **2** |
| image SHA-256 | 4 | 32 |
| RSA modulus | 36 | 384 |
| exponent | 420 | 4 |
| R | 424 | 384 |
| M′ | 808 | 4 |
| signature | 812 | 384 |
| CRC32 over bytes 0..1196 | 1196 | 4 |
| padding | 1200 | 16 |

- The block is 1216 bytes in total.
- The eFuse key digest is SHA-256 over bytes 36..812 (776 bytes).
- A sector holds up to 3 blocks, and unused space is 0xFF.
- The crate matches all of this.
- The brief said "3 padding bytes". The page and the offset arithmetic (1 + 1 + 2 = 4) both give 2 reserved bytes, and the crate correctly uses 2.

| Location | Issue | Status |
|---|---|---|
| `src/crc.rs` | Reflected 0xEDB88320, init and xorout 0xFFFFFFFF, so this is CRC-32/ISO-HDLC with check value 0xCBF43926. | OK |
| `src/block.rs:223` | sha2 0.10 API, checked against local `sha2-0.10.9`, `digest-0.10.7` and `generic-array-0.14.7`: `Digest::digest(impl AsRef<[u8]>) -> GenericArray<u8,U32>`. `.into()` to `[u8;32]` exists: `From` impl under `cfg(relaxed_coherence)` (set by the build script for rustc ≥ 1.41), otherwise `Into`. | OK |
| `src/block.rs:241` | Author's concern: `&format_args!(..)` passed inline to `DebugStruct::field`. The temporary is consumed within the statement and never stored, so it is valid. | OK |
| `src/block.rs:66-71, 93-94` | `split_first_chunk` is stable since 1.77. `take::<N>` turbofish with a late-bound lifetime is allowed because no lifetime argument is given. `*take::<1>(..).ok_or(..)?` parses as a deref of the `?` result. | OK |
| `src/sector.rs:107-113` | RPIT `valid_blocks` captures a copied `SignatureSector<'a>`, not `&self`, so it compiles under edition 2021 capture rules. | OK |
| `Cargo.toml:22`, `docs/design.md:39` | Said sha2 0.10 is "MSRV 1.72, edition 2021". The local source shows edition 2018, no `rust-version`, and a README MSRV of 1.41. | **Fixed** (comment and doc; CHANGELOG updated) |
| `src/error.rs:16-17`, README | "Version `0x03` = ECDSA" is not stated on the ESP32-S3 page, which lists only 0x01 (v1) and 0x02 (v2). | Open: verify in ESP-IDF `esp_secure_boot.h` |
| `src/sector.rs:50` | Derived `Debug` prints the whole slice (up to 4096 bytes). The data is public, but the output is verbose. | Open (nit) |
| `src/sector.rs:20` | `Slot` is not `#[non_exhaustive]`. | Open (design choice) |

Definite errors fixed: 1 (documentation/manifest comment; no code errors). Compile confidence (estimate): **high**.

## Files edited

- `crates/embedded-sec-secure-boot-block/Cargo.toml` (comment only)
- `crates/embedded-sec-secure-boot-block/docs/design.md`
- `crates/embedded-sec-secure-boot-block/CHANGELOG.md`
- `crates/embedded-sec-secure-boot-block/docs/validation.md`
- `crates/embedded-sec-report-export/docs/validation.md`
- `crates/embedded-sec-resource-budget/docs/validation.md`
