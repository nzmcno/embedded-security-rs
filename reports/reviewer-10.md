# reviewer-10: independent static review (2026-12-19)

This review only read the code. Nothing was compiled, run or tested. The compile-confidence levels below are estimates, not compilation results.

## embedded-sec-entropy-estimate

Files read: Cargo.toml, README.md, THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, src/{lib,error,bits,fixed,histogram,estimators,profile}.rs, tests/public_api.rs, examples/region_triage.rs.

| Location | Issue | Status |
|---|---|---|
| src/fixed.rs:40-64 | log2 overflow/correctness | OK. The mantissa stays in [2^31, 2^32), so m² < 2^64. Powers of two are exact. Doubling adds exactly 1<<16. The function is monotone. |
| src/fixed.rs:68-90 | isqrt | OK. Standard base-4 method, no overflow. |
| src/estimators.rs:50-68 | Shannon | OK. Hand-derived: 256 symbols → 8.0 exactly; two equiprobable symbols (k = 3) → 1.0 exactly; (1/4, 3/4) → 53168; counts 1..4 → 121008. |
| src/estimators.rs:124-146 | chi-square | OK. Exact; test vectors 0, 255000, 255 and 508 all hold. |
| src/estimators.rs:232-262 | MCV against SP 800-90B §6.3.1 | Formula matches. Each value once: p_u = 59995324 (Q32), bound 403810 Q16 (6.16165 bits). |
| src/estimators.rs:232-262 | All rounding steps lower p_u, so bits_per_byte is a few Q16 units less conservative than the exact value | open (minor) |
| src/profile.rs | window counts, incremental update, regions | OK. Hand-checked. |
| tests/public_api.rs | synthetic image | OK. Windows are exactly 0/0/4/4/8/8/8/8 bits; 3 regions. |

Fixes made: none. Compile confidence (estimate): high.

## embedded-sec-signal-statistics

Files read: Cargo.toml, README.md, THIRD_PARTY_NOTICES.md, CHANGELOG.md, docs/{design,validation}.md, src/{lib,error,sample,math,ring,running,moving,percentile,crossings,histogram}.rs, tests/public_api.rs, examples/rssi_summary.rs.

| Location | Issue | Status |
|---|---|---|
| src/moving.rs:102-107, README.md:70, docs/design.md | Claim was "≤ 1 Q16 unit bias, below a negative-going input". In fact the EMA converges exactly from above and can stall up to ceil(65536/alpha)-1 units below from below (65 units at alpha 1000; about 1 sample unit at alpha 1). | fixed (docs) |
| README.md:64-65, docs/design.md, src/running.rs std_dev_q16 | Claim was "std dev ≤ 1 Q16 unit below the true value". Std dev is the sqrt of the floored Q16 variance, so the error can reach < 2^-8. | fixed (docs) |
| src/running.rs std_dev_q16 | Could compute isqrt(floor(c·2^32/n²)) to get an exact floor | open (behaviour change; left to the author) |
| src/sample.rs | sealed trait | OK. `pub trait Sealed` sits in a private module; `i64::from` exists for all six types. |
| src/running.rs, moving.rs, ring.rs, percentile.rs | overflow paths | OK. Checked or bounded (d² < 2^66, EMA temporary < 2^65, ring indexes < N, copy_within guarded by len < N). |
| all tests | hand derivations | OK. Includes 299593, 352922, 576716, -678/-68, -72, -69, and the hysteresis sequences. |
| README / lib.rs | RAM estimates are slightly low or inconsistent (RunningStats ~80 B on 64-bit; MovingAverage overhead ~32 vs ~40 B) | open (estimate only) |

Fixes made: 2 documentation errors, in rustdoc, README and design.md. CHANGELOG entry added. Compile confidence (estimate): high.

## embedded-sec-file-signatures

Files read: Cargo.toml, README.md, THIRD_PARTY_NOTICES.md, AGENTS.md, docs/{design,validation}.md, src/{lib,error,rule,builtin,identify}.rs, tests/public_api.rs, examples/triage.rs, fuzz/Cargo.toml, fuzz/fuzz_targets/identify.rs.

| Location | Issue | Status |
|---|---|---|
| src/builtin.rs:10-174 | `Rule::new`/`Pattern::new`/`masked` in const/static initializers | OK. All are const fn and every argument can be evaluated at compile time. |
| src/rule.rs:238 | const fn `with_validator(fn ptr)` | OK. Fn-pointer parameters in const fn are stable since 1.61. |
| src/builtin.rs:144 | `pub static` of `Rule` containing fn pointers | OK. `Rule` is Sync. |
| src/identify.rs:91, 162 | `&[]` in const fn / covariant `BUILTIN_RULES` | OK. |
| src/builtin.rs | magic constants | All verified: PNG, gzip (+FLG mask E0), xz, zstd, 7z, ELF (+EI_VERSION), SQLite, pcap ×4, pcapng ×2 (BOM @8), UF2 @0/@4/@508 LE, CBOR D9 D9 F7, Mach-O ×4, ZIP ×2. |
| src/builtin.rs:122-129 | ESP header offsets (1, 2, 23; 16 segments; 6 SPI modes) | OK. Matches `esp_image_header_t`. |
| tests/public_api.rs | positive and near-miss vectors | OK. All traced through the table. |
| THIRD_PARTY_NOTICES.md | libfuzzer-sys NCSA | open (already flagged for human review) |

Fixes made: none. Compile confidence (estimate): high.
