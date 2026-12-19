# followup-03: reviewer open items (2026-12-19)

Method: static editing only. No cargo, rustc, tests, examples or project
scripts were run, and no state-changing git commands were used. Nothing here
has been compiled. Every touched crate has a "Follow-up (followup-03)" section
in `docs/validation.md` stating **Validation: NOT_RUN**, and an entry under
"## Unreleased" in `CHANGELOG.md`, placed above "## 0.1.0 — unreleased".

Process note: some text edits were applied with short inline `python3`
string-replace snippets instead of the Edit tool. These were plain file-text
substitutions with exact-match assertions. No project code, build or test was
executed.

Line numbers are approximate where noted ("~"), because files were edited
after the numbers were taken.

## Summary

| # | Crate | Status |
|---|---|---|
| 1 | embedded-sec-log-normalize | FIXED |
| 2 | embedded-sec-dependency-manifest | FIXED |
| 3 | embedded-sec-mdns-inventory | FIXED |
| 4 | embedded-sec-coap-policy | FIXED (default behaviour change) |
| 5 | embedded-sec-ir-timing-analysis | FIXED (behaviour change for direct `rc5::decode` callers) |
| 6 | embedded-sec-binary-regions | FIXED |
| 7 | embedded-sec-signature-match | FIXED |
| 8 | embedded-sec-audit-findings / embedded-sec-audit-records | FIXED |
| 9 | embedded-sec-secure-boot-block | FIXED |
| 10 | embedded-sec-wifi-security-profile | DECLINED (evidence insufficient; documented as open). AKM 13 unchanged, rationale documented |

## 1. embedded-sec-log-normalize (reviewer-22)

### Changes

- **`src/limits.rs:24-38`: two new fields on the `#[non_exhaustive]` `Limits`.**
  - `allow_unknown_rfc5424_version: bool`, default `false`.
  - `strict_sd_param_escapes: bool`, default `false`.
  - `new()` keeps its 4-argument signature (both flags default to `false`).
  - New `const fn` builders: `with_unknown_rfc5424_version` and `with_strict_sd_param_escapes`.
- **`src/error.rs`: new `ParseError::UnsupportedVersion`.**
  - `InvalidVersion` is still used for malformed digits (`0`, `1000`, `01`).
- **`src/rfc5424.rs:24,~449`: VERSION 2..=999 is now rejected by default.**
  - Rationale: RFC 5424 §6.2.2 defines only VERSION 1. A later version's header layout is unknown, so reading it with the v1 grammar could mislabel fields.
  - Opt-in acceptance keeps the value in `Rfc5424Record::version`.
- **`src/rfc5424.rs`: unescaped `]` inside PARAM-VALUE (RFC 5424 §6.3.3).**
  - It is still tolerated by default, because the value can only end at an unescaped `"`, so the parse is unambiguous.
  - It is now reported through the new `StructuredData::has_unescaped_bracket()` (~:109).
  - Strict mode rejects it with `InvalidStructuredData` (~:344).
  - Internal helpers `next_param` and `next_element` now return the flag; the public iterators discard it.
- **Tests:**
  - Unit tests: `unsupported_version_rejected_by_default`, `unescaped_bracket_in_param_value` and `builders_set_only_their_flag`, plus a Display test.
  - Integration tests (`tests/integration.rs`): `rfc5424_unsupported_version_is_rejected_unless_allowed` and `rfc5424_unescaped_bracket_lenient_by_default_strict_on_request`.
  - Proptest and fuzz invariant: a strict parse never reports the flag.
- **Docs:** README, `docs/design.md` (new section "RFC 5424 conformance options"), CHANGELOG and validation.

### Residual questions

- `NormalizedRecord` carries neither VERSION nor the bracket flag. Callers must call `parse_rfc5424` directly to see them.
- Strict mode reuses `InvalidStructuredData` rather than adding a dedicated variant.
- `specifications/log-normalize.md` is not updated; it was outside the scope of this task.

## 2. embedded-sec-dependency-manifest (reviewer-22)

Grammar was checked against SPDX 2.3.1 Annex D and SPDX 3.0.1 Annex B, both fetched 2026-12-19:

- SPDX 2.3.1 Annex D: `idstring = 1*(ALPHA / DIGIT / "-" / ".")`; `+` is allowed only as a suffix on a license-id; D.2 requires operators to match case-sensitively.
- SPDX 3.0.1 Annex B: operators are all-uppercase or all-lowercase.

### Changes

- **(a) Operator-looking identifiers are now an error.**
  - Code: `src/spdx.rs` ~352-360 (`OPERATOR_WORDS`, `is_operator_word`) and lexer ~400-420.
  - Any case variant of `and`/`or`/`with` that is not an accepted operator is rejected with the new `SpdxError::OperatorAsIdentifier` (`src/error.rs:100-107`). This includes lowercase in strict mode, mixed case, and any spelling followed by `+` (`AND+`, `and+`).
  - Behaviour change: `MIT and Apache-2.0` used to return `UnexpectedToken` and now returns `OperatorAsIdentifier`.
- **(b) New SPDX 3.0 lowercase-operator mode.**
  - New field `SpdxLimits::allow_lowercase_operators` (`src/spdx.rs:44-48`), default `false`, with the builder `with_lowercase_operators` (~:69-76).
  - Existing call sites need no change: `SpdxLimits` was already `#[non_exhaustive]`, and construction goes through `DEFAULT` plus builders.
- **(c) Lockfile root `version` must be the integer 3 or 4.**
  - Code: `src/lock.rs:340-351`.
  - Any other value, including non-integer types, returns the new `LockErrorKind::UnsupportedFormatVersion` (`src/error.rs:29-33`).
  - A second root `version` returns `DuplicateKey`.
  - Files without a root `version` (formats v1/v2) behave as before.
  - This is an error rather than a finding: Cargo itself refuses lockfile versions it does not understand, and every later record would be untrustworthy. Documented in the `lock.rs` module docs and `docs/design.md`.
- **Tests:**
  - Unit tests: `operator_words_are_never_license_ids`, `lowercase_operator_mode_spdx_3` and `root_format_version_restricted_to_3_or_4`.
  - Integration tests: `unsupported_lockfile_format_version_is_rejected` and `operator_words_and_lowercase_mode`.
  - Proptest: both modes, plus `mixed_case_operator_words_never_parse_as_ids`.
  - The fuzz target now runs all four mode combinations.
- **Docs:** README, design, CHANGELOG and validation.

### Residual questions

- A future Cargo lockfile v5 is rejected until it is added explicitly.
- In lowercase mode, uppercase and lowercase operators may be mixed within one expression (SPDX 3.0.1 restricts case per word only).
- `specifications/dependency-manifest.md` is not updated; it was outside the scope of this task.

## 3. embedded-sec-mdns-inventory (reviewer-21)

### Changes

- **`src/inventory.rs:549`:** `cache_flush_records` is incremented only when `apply` (the header says QR = 1, response).
  - `Message::records()` already yields exactly the answer, authority and additional sections, never questions.
- **`src/inventory.rs:~261-270`:** field docs updated. `records` is now described as "answer, authority and additional sections". The `cache_flush_records` doc cites RFC 6762 §10.2.
- **Tests (`tests/inventory.rs`):**
  - New `cache_flush_statistic_counts_response_records_only` (:266).
    - Query case: a query with a flagged known answer and a flagged additional A record gives `records = 2`, `cache_flush_records = 0`.
    - Response case: `printer_announcement` gives 4 records, 3 of them flagged (SRV, TXT, A), so `cache_flush_records = 3`.
  - The existing query test also asserts `cache_flush_records == 0`.
- **Docs:** invariant in `docs/design.md`, CHANGELOG and validation.

Status: FIXED.

### Residual question

A cache-flush bit set in a query is not reported as an anomaly. It is not counted anywhere.

## 4. embedded-sec-coap-policy (reviewer-14)

RFC 7252 was checked on rfc-editor.org (2026-12-19):

- §5.4.1: unrecognized elective options are silently ignored.
- §5.4.3: an option value with a length outside the defined range is treated like an unrecognized option.
- §5.4.5: supernumerary occurrences of a non-repeatable option are treated like unrecognized options.
- §5.4.6: odd option numbers are critical.

### Changes

- **`src/policy.rs:60,82`:** new flag `CoapPolicy::strict_elective_options`, default `false`, with the builder `with_strict_elective_options`.
- **`src/finding.rs:64,111`:** new variant `FindingKind::IgnoredElectiveOption(Violation)` with `Severity::Info`.
- **`src/validate.rs`:**
  - `validate_message` (:18) keeps its signature and uses the default policy.
  - New `validate_message_with_policy` (:43), re-exported from `lib.rs`.
  - The shared implementation is crate-private `validate_counting` (:62).
  - In default mode, a repeated or wrong-length **elective** occurrence produces the Info finding. It is not counted as a violation, and its value is not checked further.
  - Strict mode keeps the old violation behaviour.
  - Critical options are always violations.
- **`src/monitor.rs:22,122`:** validates with the caller's policy. New counter `Counters::ignored_elective_options`.
- **Tests:**
  - Unit tests in `validate.rs`: four new tests, with hand-encoded datagrams.
  - Monitor test: `ignored_elective_options_are_counted`.
  - `tests/messages.rs`:
    - ETag and Observe expectations updated: Info by default, violation in strict mode.
    - New `repeated_elective_option_follows_policy`.
    - Strict-mode checks on the critical Uri-Host option.
  - The fuzz target also runs strict mode.
- **Docs:** README, `docs/design.md` (section "Malformed elective options"), CHANGELOG (marked as a behaviour change) and validation.

Status: FIXED.

### Residual questions

- §5.4.3 words the length rule for requests. The crate applies it to responses too (documented).
- Observe counting in `CoapMonitor` still reads the first Observe value even when its length is invalid (README limitation).
- The default behaviour changed. Callers wanting the old reporting set the flag to `true`.

## 5. embedded-sec-ir-timing-analysis (reviewer-16)

### Changes

- **`src/protocol/rc5.rs:24-46`: new `pub const MIN_TRAILING_GAP_US: u32 = 4 * HALF_BIT_US` (3556 µs).**
  - The derivation is in the doc comment:
    - The longest space inside a frame is 1778 µs, which is at most 2667 µs at the maximum ±50 % tolerance.
    - SB-Projects rc5.php (fetched 2026-12-19) gives a message of about 25 ms repeated every 114 ms, so there is roughly 89 ms of idle time between repeats.
  - This is a conservative choice by the crate, not a protocol constant; SB-Projects states no minimum pause.
- **`src/protocol/rc5.rs:105-112`: the final space is now checked against the threshold.**
  - A non-zero final space shorter than the threshold returns `DecodeError::Truncated`.
  - A zero-length final space (a capture end marker) and frames ending on a mark behave as before.
  - When the last bit is 0, the threshold applies to the whole measured space.
- **`src/error.rs:45-46`:** the `Truncated` doc is updated.
- **Tests:**
  - Unit tests, `rc5.rs` ~:202-287:
    - A gap of about 89 ms is accepted.
    - 3556 µs is accepted and 3555 µs is truncated.
    - Final spaces of 1, 889 and 1778 µs are truncated.
    - A zero-length final space is accepted.
    - A last-bit-0 frame is tested with and without a gap (fixture derivation is in a comment).
  - Integration tests (`tests/protocols.rs:189-233`): `rc5_final_space_must_be_an_inter_frame_gap` and `rc5_last_bit_zero_layout_and_gap`.
  - Proptest: `rc5_round_trip_with_trailing_gap`.
  - Existing fixtures all end on a mark, so none had to change.
- **Docs:** README, design, CHANGELOG (behaviour change) and validation.

Status: FIXED.

### Residual questions

- The threshold is fixed (`decode` takes only a `Tolerance`). A `decode_with_gap` variant could make it configurable later.
- A custom tolerance with an absolute floor above about 889 µs is outside the design range.
- The NEC and SIRC decoders still accept any final space; they were out of scope.

## 6. embedded-sec-binary-regions (reviewer-13)

### Changes

- **`src/label.rs:11`:** new private `const LABEL_MAX_LEN: usize = 16`, used for:
  - the `bytes` field type (:20);
  - `Label::EMPTY` (:30);
  - the buffer in `Label::new` (:45).
- **`src/label.rs:26`:** `pub const MAX_LEN: usize = LABEL_MAX_LEN` stays public as an alias. There is no public API change.
- **Tests:** new unit test `max_len_alias_matches_module_const` (:154).
- **Docs:** CHANGELOG and validation.

Status: FIXED.

### Residual question

The separate Clippy `manual_range_contains` note (lint only) is unchanged.

## 7. embedded-sec-signature-match (reviewer-13)

### Changes

- `#[non_exhaustive]` added to:
  - `Condition` (`src/rule.rs:7`);
  - `OffsetConstraint` (`src/pattern.rs:245`; `#[derive(Default)]` with `#[default] Anywhere` remains valid, because only a non-exhaustive *variant* cannot be the default);
  - `FeedStatus` (`src/scanner.rs:9`);
  - `Verdict` (`src/scanner.rs:19`).
- `tests/matching.rs:99,143`: the two exhaustive `match` expressions on `OffsetConstraint` gained `_ => unreachable!(..)` arms. The strategy only generates the three existing variants.
- No other changes were needed. The example, fuzz targets and doctests only construct or compare these enums, and in-crate matches are unaffected.
- **Docs:** `docs/design.md`, CHANGELOG and validation.

Status: FIXED.

## 8. embedded-sec-audit-findings and embedded-sec-audit-records (reviewer-12)

### Changes

- **`embedded-sec-audit-findings/src/evidence.rs:11`: `Locator` is now `#[non_exhaustive]`.**
  - The only exhaustive match is in-crate (`src/json.rs:129`).
  - Tests, examples and fuzz code never match on or construct `Locator` variants (checked by search).
- **`embedded-sec-audit-records/src/chain.rs:70`: the struct `ChainError` is now `#[non_exhaustive]`.**
  - Struct literals exist only in `src/chain.rs` (`verify_chain` and its unit tests), where the attribute has no effect.
  - `tests/formats.rs:130` only reads `err.kind`, which is still allowed.
  - The example uses `?`.
- **Docs:** `docs/design.md`, CHANGELOG and validation in both crates.

Status: FIXED. No test needed updating.

## 9. embedded-sec-secure-boot-block (reviewer-15)

### Changes

- **`src/sector.rs:26`: `Slot` is now `#[non_exhaustive]`.**
- **`examples/inspect_sector.rs:45`:** gained a wildcard arm.
- **Doc snippets:** the README snippet and the `rust,ignore` snippet on `SignatureSector` (`src/sector.rs:54`) gained wildcard arms too.
- **Tests and fuzz:** unchanged. The tests use `let … else`, `==` and `is_valid()`, and the fuzz target uses `if let`.
- **Docs:** design, CHANGELOG (bullet added to the existing "## Unreleased" section) and validation.

Status: FIXED.

## 10. embedded-sec-wifi-security-profile (followup-01 open questions)

### Decision on the WEP/TKIP exclusion for WPA3-Personal labels

Status: **DECLINED**, documented as open. The evidence checked on 2026-12-19:

- **The cited paraphrase.** `docs/design.md` cites AOSP `ScanResultUtil` (mirror `Reginer/aosp-android-jar`, android-36), which I re-read. It checks TKIP and PMF only in its WPA3-Enterprise helpers (§3.2/§3.3). Its SAE helpers match the "SAE" capability alone.
- **The specification.** The WPA3 Specification PDF (v3.1 and v3.4) and the Wi-Fi Alliance deployment guide redirect to a sign-in page.
- **Secondary sources.** Search results (a Zebra integration guide, an Intel white paper, Aruba docs) state that WEP/TKIP is not used with WPA3. None of them quotes normative text.

The cited paraphrase therefore does not support the change. WPA3-Personal labels stay AKM-defined, consistent with how missing PMF is handled (as a finding, not a label change). Advertised WEP/TKIP is still reported by `assess` as `WepCipherSuite` / `TkipCipherSuite` (`src/assess.rs:582-586`), so the risk is still reported.

### AKM 13 handling

Unchanged: AKM 13 alone stays `Wpa2Enterprise`. The rationale is now documented:

- AOSP checks AKM 12 only for Suite-B-192.
- "AKM 12 or 13" comes from a secondary summary.
- AKM 13 is an FT AKM. A 192-bit BSS normally also advertises AKM 12, which already yields `Wpa3Enterprise192`.
- Leaving AKM 13 alone as `Wpa2Enterprise` understates the profile rather than overstating it.

### Changes

- `docs/design.md:146`: new section "WPA3-Personal ciphers and AKM 13 (follow-up followup-03)". The open-questions list is reworded to match.
- `src/profile.rs:318`: new unit test `wpa3_personal_and_akm13_labels_are_akm_defined` pins the current behaviour:
  - SAE with a TKIP or WEP-104 group cipher is labelled `Wpa3Personal`.
  - PSK+SAE with a TKIP pairwise cipher is labelled `Wpa3PersonalTransition`.
  - AKM 13 alone is labelled `Wpa2Enterprise`.
- README limitation bullet, CHANGELOG (bullet in the existing "## Unreleased") and validation updated.
- `classify_rsn` is unchanged.

### Residual question

If someone with access confirms that WPA3 Specification §2.2/§2.3 forbids WEP/TKIP for WPA3-Personal, apply the existing `modern_ciphers` check to the SAE branch of `classify_rsn` and update the pinning test.

## Files changed

- `crates/embedded-sec-log-normalize/`:
  - `src/{limits,error,rfc5424,lib}.rs`
  - `tests/{integration,proptest_never_panics}.rs`
  - `fuzz/fuzz_targets/normalize_and_export.rs`
  - `README.md`, `CHANGELOG.md`, `docs/{design,validation}.md`
- `crates/embedded-sec-dependency-manifest/`:
  - `src/{spdx,lock,error}.rs`
  - `tests/{integration,proptest_never_panics}.rs`
  - `fuzz/fuzz_targets/spdx_expression.rs`
  - `README.md`, `CHANGELOG.md`, `docs/{design,validation}.md`
- `crates/embedded-sec-mdns-inventory/`:
  - `src/inventory.rs`
  - `tests/inventory.rs`
  - `CHANGELOG.md`, `docs/{design,validation}.md`
- `crates/embedded-sec-coap-policy/`:
  - `src/{policy,finding,validate,monitor,lib}.rs`
  - `tests/messages.rs`
  - `fuzz/fuzz_targets/parse_message.rs`
  - `README.md`, `CHANGELOG.md`, `docs/{design,validation}.md`
- `crates/embedded-sec-ir-timing-analysis/`:
  - `src/protocol/rc5.rs`, `src/error.rs`
  - `tests/{protocols,properties}.rs`
  - `README.md`, `CHANGELOG.md`, `docs/{design,validation}.md`
- `crates/embedded-sec-binary-regions/`:
  - `src/label.rs`
  - `CHANGELOG.md`, `docs/validation.md`
- `crates/embedded-sec-signature-match/`:
  - `src/{rule,pattern,scanner}.rs`
  - `tests/matching.rs`
  - `CHANGELOG.md`, `docs/{design,validation}.md`
- `crates/embedded-sec-audit-findings/`:
  - `src/evidence.rs`
  - `CHANGELOG.md`, `docs/{design,validation}.md`
- `crates/embedded-sec-audit-records/`:
  - `src/chain.rs`
  - `CHANGELOG.md`, `docs/{design,validation}.md`
- `crates/embedded-sec-secure-boot-block/`:
  - `src/sector.rs`
  - `examples/inspect_sector.rs`
  - `README.md`, `CHANGELOG.md`, `docs/{design,validation}.md`
- `crates/embedded-sec-wifi-security-profile/`:
  - `src/profile.rs`
  - `README.md`, `CHANGELOG.md`, `docs/{design,validation}.md`
- `reports/followup-03.md`
