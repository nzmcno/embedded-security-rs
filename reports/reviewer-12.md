# Report reviewer-12 (independent static review)

Date: 2026-12-19. Method: reading only. No cargo, rustc, rustfmt, tests, examples or project code were run, and no git commands that change state. Validation stays NOT_RUN. Compile-confidence figures are estimates, not compilation results.

Disclosure: I ran one inline `python3 -I -c` arithmetic check. It recomputed two public reference values: FNV-1a-64("a") and SHA-256("abc"). This used no project code or files. Both values matched the expectations already in the code. Strictly, this was a deviation from the "no scripts" rule.

Scope: `crates/embedded-sec-audit-findings`, `crates/embedded-sec-audit-records`, `crates/embedded-sec-scope-policy`. I read every file in `src/`, `tests/`, `examples/` and `fuzz/`, plus `Cargo.toml`, `README.md`, `docs/` and `THIRD_PARTY_NOTICES.md` for each crate.

## embedded-sec-audit-findings

| Location | Issue | Status |
|---|---|---|
| `src/code.rs:51-80` (author note) | `const fn FindingCode::new` writes `bytes[i] = b` in a `while` loop. | OK at 1.81. Built-in array/slice index places are allowed in `const fn` (const loops since 1.46). The `const` call sites with a `match` and `panic!("literal")` have no drop glue. |
| `src/json.rs:26-52` | RFC 8259 escaping. | OK. `"` and `\` are escaped, as are `\b \f \n \r \t`. Every other byte < 0x20 becomes `\u00XX` in lowercase. U+007F and non-ASCII pass through. Slices are cut only at ASCII byte positions. |
| `src/json.rs:80-84, 112-114` | `JsonEscaper` passes `self.inner` and `w` to `&mut W` parameters. | OK. Both are reborrowed implicitly. |
| `src/json.rs` tests, `tests/public_api.rs` | serde_json `Value` comparisons and proptest macros. | OK. `PartialEq<&str>/<i32>` exist. Trailing commas are accepted by proptest 1.12. The regex strategies need `regex-syntax`, which the `std` feature enables. |
| Test expectations | I derived them again by hand: masks, the evidence digest hex, the sort order, and where the `SliceWriter` fails. | All correct. |
| `THIRD_PARTY_NOTICES.md` | The serde_json row said "not in local registry". | FIXED. The registry holds 1.0.154 and 1.0.157, and I checked the license. |
| `src/evidence.rs` `Locator` | Not `#[non_exhaustive]`. | OPEN. This is an API choice, not an error. |

Definite errors fixed: 0. Compile confidence (estimate): high.

## embedded-sec-audit-records

| Location | Issue | Status |
|---|---|---|
| `src/chain.rs:19-47` | sha2 0.10 API. | OK. I checked it against local `digest-0.10.7/src/digest.rs`: `Digest::{new, update(impl AsRef<[u8]>), finalize, digest}`. Only `Digest` is in scope. Default features are off, and neither sha2 0.10.9 nor digest 0.10.7 declares a `rust-version`. |
| `src/binary.rs:33-42` | Size constants. | OK. They come to 21, 34, 52, 330 and 332. `full_record()` encodes to exactly 332 bytes. |
| `src/binary.rs` tests | Byte offsets, hand-built frames, truncation and buffer-too-small loops. | All correct: outcome at offset 22, count at 23, fields at 24..29. |
| `src/log.rs` | Ring index math and anchor handling. Sequences fail closed before `u64::MAX` is ever assigned. `#[cfg]` is used on `let` and on statements. | OK. |
| `src/chain.rs` tests | Tamper at frame offset 12, swap giving `SequenceGap`, inference for `iter::empty()`, and resume. | OK. |
| FNV-1a (author note) | Not used in this crate. | N/A |
| `THIRD_PARTY_NOTICES.md` | The serde_json row was UNVERIFIED. | FIXED. Local copies and license checked. |
| `src/chain.rs:65` `ChainError` | Plain struct with public fields, not `#[non_exhaustive]`. | OPEN. API choice. |

Definite errors fixed: 0. Compile confidence (estimate): high.

## embedded-sec-scope-policy

| Location | Issue | Status |
|---|---|---|
| `src/net.rs:8-24`, `src/link.rs:83-90` | Shift-overflow traps. | OK. Prefix 0 is special-cased, so shift amounts are 0..=31, 0..=127 and 16..=63. Constructors bound the prefix before any shift. |
| `tests/enforcement.rs:301-315` | Reference containment shifts. | OK. `u64 >> 32` is in range. `u128::checked_shr(128)` returns `None`, which the test maps to 0. |
| `src/net.rs:346` (author note) | The test expects `"192.000.2.0/24"` to be rejected. | OK, test kept. Since Rust 1.55, `Ipv4Addr::from_str` rejects octal-looking octets: std docs cite RFC 6943, and `read_number` refuses a leading `0` followed by another digit. `core::net` with `FromStr` is in core since 1.77. |
| MSRV | Inline const 1.79, `utf8_chunks` 1.79 (core), `to_ipv4_mapped` 1.63, `core::error::Error` 1.81. | OK. |
| `src/enforcer.rs` | `[None; B]` needs `Option<Bucket>: Copy`, which holds. The subtraction is guarded. | OK. I derived the refill table and every integration scenario again by hand, including the FNV-1a "a" vector. |
| `Target`/`Matcher`/`MacAddr`/`Ssid` `Debug` | Derived `Debug` prints identifiers. | OPEN. Policy decision. These are caller-authorized scope data. |

Definite errors fixed: 0. Compile confidence (estimate): high.

## Files edited

- `crates/embedded-sec-audit-findings/THIRD_PARTY_NOTICES.md` (serde_json row)
- `crates/embedded-sec-audit-records/THIRD_PARTY_NOTICES.md` (serde_json row)
- `crates/embedded-sec-{audit-findings,audit-records,scope-policy}/docs/validation.md`: appended a "Static review (independent)" section to each
- `reports/reviewer-12.md`
