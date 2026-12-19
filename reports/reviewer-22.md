# reviewer-22: independent static review (2026-12-19)

Method: static reading only. No cargo, rustc, tests, examples or scripts were run. No
state-changing git commands were used. Validation status of all three crates stays
NOT_RUN. Compile confidence figures are estimates, not compilation results.

Coordinator correction applied: in `const`/`static` initialisers use `b"abc" as &[u8]`
(or a declared type), never `&b"abc"[..]`. None of my edits touch a const or static
initialiser. Every `&b"..."[..]` I added is in a test or example function body.

## embedded-sec-log-normalize

Files read: `Cargo.toml`, `README.md`, `CHANGELOG.md`, `THIRD_PARTY_NOTICES.md`,
`docs/{design,validation}.md`,
`src/{lib,error,limits,cursor,text,severity,time,rfc5424,rfc3164,esp_idf,logfmt,record,export}.rs`,
`tests/{integration,proptest_never_panics}.rs`, `examples/normalize_lines.rs`,
`fuzz/Cargo.toml`, `fuzz/fuzz_targets/normalize_and_export.rs`.

| Location | Issue | Status |
|---|---|---|
| `src/rfc5424.rs` `parse_rfc5424` (timestamp) | RFC 5424 §6.2.3 TIME-SECFRAC is `1*6DIGIT`, but the shared `parse_rfc3339` accepts up to 9 digits (on purpose, for logfmt). So RFC 5424 lines with 7–9 fraction digits were accepted, contradicting the parser's "first violation of RFC 5424 §6" contract. | Fixed: `secfrac_digits` + `MAX_SECFRAC_DIGITS = 6` → `InvalidTimestamp`. Added tests for 7 digits (reject) and 6 digits (accept). Doc note added in `src/time.rs`. |
| `src/time.rs` tests | Known answers recomputed: 2003-10-11T22:14:15Z = 1 065 910 455; 2003-08-24T05:14:15-07:00 = 1 061 727 255; `days_from_civil(2000,1,1)` = 10 957; 2000-03-01 = 11 017; extreme inputs fit in i64. | Verified |
| `src/severity.rs` | PRI 34 → auth(4)/crit(2); 165 → local4(20)/notice(5); 191 → local7/debug; 192 rejected. | Verified |
| `src/export.rs` | RFC 8259 escaping, C1/U+2028/U+2029 escaping, UTF-8 replacement state machine, and the golden JSON string (line continuations) traced byte by byte. `write!` on `W: Write + ?Sized` is fine. | Verified |
| `src/record.rs` `Fields::next` | `if let Some((id, params)) = current` followed by `*current = ...` on `&mut Option<..>`: NLL-legal, because the returned data is `'a`, not the borrow. | No issue |
| `src/rfc5424.rs`, `esp_idf.rs`, `logfmt.rs`, `rfc3164.rs` tests | Every error-case table entry traced through the parser. ESP-IDF colour forms (`ESC[0;32m … ESC[0m`), tag window of 64/65 bytes, logfmt grammar cases. | Verified |
| `tests/proptest_never_panics.rs` | Trailing comma in a `proptest!` parameter list is accepted (proptest-1.12.0 `sugar.rs` `$(,)?`). Regex string strategies need `std`, which pulls `regex-syntax`, and `std` is enabled. | Verified |
| Open | VERSION 2..=999 is accepted (RFC 5424 defines 1); an unescaped `]` in PARAM-VALUE is accepted; MSG is not UTF-8 validated. All are documented or lenient by design. | Open (documented in validation.md) |

Definite errors fixed: 1 (spec conformance). Compile errors found: 0.
Compile confidence (estimate): high.

## embedded-sec-config-audit

Files read: `Cargo.toml`, `README.md`, `CHANGELOG.md`, `THIRD_PARTY_NOTICES.md`,
`docs/{design,validation}.md`, `src/{lib,error,value,rule,finding,engine,sdkconfig,export}.rs`,
`tests/{integration,proptest_never_panics}.rs`, `examples/esp_idf_sdkconfig_audit.rs`,
`fuzz/Cargo.toml`, `fuzz/fuzz_targets/sdkconfig_evaluate.rs`.

| Location | Issue | Status |
|---|---|---|
| `src/engine.rs` `matches_known_default` | `subtle` API checked against local subtle-2.6.1. The `[T]` impl is not feature-gated, so it works with `default-features = false`. `Choice` `From<u8>`/`BitOrAssign`/`Into<bool>` exist. subtle's own doc says the slice comparison "short-circuits if the lengths … are different". README, design.md and the code comment all say lengths are not hidden. | Verified |
| `src/rule.rs`, `value.rs`, `finding.rs` | `const fn` struct-update builders (`..self`) on types without drop glue; `[PLACEHOLDER; N]`; `static RULES` with `Check::OneOf(&[b"x", b"yy"])` (expected-type coercion into the array elements). | No issue |
| `src/sdkconfig.rs` `parse_sdkconfig` | Lifetime juggling (`mem::take(&mut scratch)` + `split_at_mut_checked`, `&'a mut` → `&'a` coercion into `ConfigValue::Str`) and the `Copy` error closure are sound. Hex/int/negative boundary cases and quoted escapes hand-traced. | No issue |
| `src/sdkconfig.rs:327` | `stats.skipped += 1` could overflow in theory: with `max_lines == u32::MAX` the line counter saturates. | Hardened: `saturating_add` |
| `examples/esp_idf_sdkconfig_audit.rs` | Clearly labelled ILLUSTRATIVE, "not Espressif guidance". All 13 option names checked against the ESP-IDF `release/v5.3` Kconfig sources: all present. `ESP_SYSTEM_MEMPROT_FEATURE` is absent on `master` (now `ESP_SYSTEM_MEMPROT*`), as the file's note says. The `BOOTLOADER_LOG_LEVEL` int mapping (NONE=0 … VERBOSE=5) is confirmed, but the comment called it an unverified assumption. | Comment updated to cite the check. Rule text: "(IDF v5.3 mapping)" |
| `tests/integration.rs` | Expected stats (7 entries, 1 skipped) and findings (FE, JTAG, LOG, PW) traced. The secret never appears in export or Debug output (sensitive entry is redacted). | Verified |
| Open | `SECURE_*_ALLOW_*` / `ALLOW_JTAG` exist only under development or insecure options (the rules use `Ignore`). ESP-SEC-003 reports `Missing` when flash encryption is off. Acceptable for an illustrative set. | Open (documented) |

Definite errors fixed: 0 compile errors. 1 hardening change, 1 doc correction.
Compile confidence (estimate): high.

## embedded-sec-dependency-manifest

Files read: `Cargo.toml`, `README.md`, `CHANGELOG.md`, `THIRD_PARTY_NOTICES.md`,
`docs/{design,validation}.md`, `src/{lib,error,lock,spdx,audit,finding}.rs`,
`tests/{integration,proptest_never_panics}.rs`, `examples/audit_lockfile.rs`,
`fuzz/Cargo.toml`, `fuzz/fuzz_targets/{cargo_lock,spdx_expression}.rs`.

| Location | Issue | Status |
|---|---|---|
| `src/lock.rs` | Reader state machine. Borrow split (`line_no` copied before `self.current.as_mut()`), `if`-branch coercion `&[u8;2]`/`&[u8;1]` → `&[u8]`, byte-string patterns on `&[u8]`. All test line numbers and limits hand-traced (stanza lines 5/13/20, TableFull at 20). | Verified |
| `src/spdx.rs` | Precedence `+ WITH AND OR`, idstring / license-ref ABNF and `+` only on license-id all match SPDX 2.3.1 Annex D (fetched). The postfix evaluator cannot underflow. Clamping to `MAX_DEPTH_CAP` is correct. All 19 error cases traced. | Verified |
| `src/spdx.rs` operator case | The crate recognises only uppercase `AND`/`OR`/`WITH`; lowercase or mixed case lexes as an identifier → `UnexpectedToken`. SPDX 2.3 D.2 says operators are matched case-sensitively. SPDX 3.0.1 Annex B also allows all-lowercase. The `SpdxError::UnexpectedToken` doc claimed "SPDX D.2 treats [lowercase] as an identifier" (D.2 says no such thing). | Documented in the module docs, the error doc and the README limitations |
| `src/audit.rs`, `tests/integration.rs`, `examples/audit_lockfile.rs`, `src/lock.rs` tests | `Some(b"...")` passed as `Option<&[u8]>` (18 sites, all non-const). These should compile through expected-input propagation, but this is the author-flagged pattern. | Hardened to `Some(&b"..."[..])` |
| `README.md`, `src/audit.rs` `LockPolicy::require_registry_checksum` | Claimed format-v1 lockfiles work if the checksum requirement is disabled. Their `[metadata]` table uses quoted keys, which the reader rejects (`UnsupportedSyntax`, as the crate's own test shows). | Fixed (docs) |
| `src/audit.rs` | `impl<'a, S: FindingSink<'a>> Counting<'_, S>` has an impl lifetime used only in a bound (legal). Turbofish `LicenseExpression::<'a, 64>`. Lock findings (7, ordered) and license findings (5) traced. | Verified |
| Open | A lone lowercase `and`/`or` or `AND+` parses as a license id. Root `version` is not restricted to 3/4. `DocumentRef-x:LicenseRef-y` is evaluated by its `LicenseRef` part only (now in the README). | Open (documented) |

Definite compile errors: 0. 2 doc corrections; 1 hardening pass.
Compile confidence (estimate): high.
