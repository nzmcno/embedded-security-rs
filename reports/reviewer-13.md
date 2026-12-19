# Report reviewer-13 (independent static review)

Date: 2026-12-19. Method: reading only. Nothing was compiled, formatted, tested or executed, and Validation stays NOT_RUN. The confidence figures below are estimates, not compilation results.

Scope: `crates/embedded-sec-binary-regions`, `crates/embedded-sec-evidence-manifest`, `crates/embedded-sec-signature-match`. I read every file in `src/`, `tests/`, `examples/` and `fuzz/`, plus `Cargo.toml`, `README.md`, `docs/` and `THIRD_PARTY_NOTICES.md`. Upstream APIs were checked against the local registry sources (`subtle-2.6.1`, `sha2-0.10.9`, `digest-0.10.7`, `proptest-1.12.0`).

## embedded-sec-binary-regions

| Location | Issue | Status |
|---|---|---|
| `src/region.rs:227-232` `slice_range` | u64→usize conversion: `usize::try_from` for both offset and len, then `checked_add` and `get`. | OK |
| `src/runs.rs:119-136` `feed` | `u64::try_from(chunk.len())` and `checked_add`; state is unchanged on overflow. | OK |
| `src/region.rs:44-55` `Region::new` | `offset + len` overflow is rejected, so the `saturating_*` calls elsewhere never saturate. | OK |
| `src/validate.rs:290-331` gap sweep | Termination bound proved: at most `2n+1` iterations; `2n+2` is enforced. | OK |
| `src/label.rs:14` | Field type `[u8; Label::MAX_LEN]` uses the struct's own inherent const. Believed fine (no query cycle). | OPEN (low risk; fallback: move it to a module-level const) |
| `src/region.rs:141` | `manual_range_contains` clippy lint, possibly (inside a `const fn`). | OPEN (lint only) |

I worked out every test expectation again by hand: the doc-test, OOB/gap, overlap pairs, unsorted/misaligned/empty, the u64 edges, truncation, the map rotate sequences and fill-run chunking. All match.

Definite errors fixed: 0. Estimate of compile confidence: high.

## embedded-sec-evidence-manifest

| Location | Issue | Status |
|---|---|---|
| `src/time.rs:98-111` `civil_from_days` | Matches Hinnant line by line. The unsigned subtractions are non-negative. | OK |
| `src/time.rs:126-144` known answers | All recomputed both through the algorithm and from day counts: 0, 68_169_600, 951_782_400 (doe 146096 → 2000-02-29), 1_709_208_000, 1_798_761_600, 4_107_542_400 (doe 36524, doy 0 → 2100-03-01), 253_402_300_799 (day 2_932_896 → 9999-12-31, 86399 s). | OK |
| `src/model.rs:104-106` | `subtle` 2.6.1: `ConstantTimeEq for [T]` and `From<Choice> for bool` exist. | OK |
| `src/self_digest.rs` | `digest` 0.10.7 `Digest::{new, update, finalize, digest}` signatures match; UFCS avoids `Update` ambiguity. | OK |
| `src/json.rs`, `src/sumfile.rs` tests | Exact JSON string, escapes, the 194/195-byte line limit and every rejection case were checked by hand. | OK |
| `fuzz/fuzz_targets/sha256sum_lines.rs:9-10` | The comment promises a byte-exact re-serialization check, but the code only checks the line count. | OPEN (comment accuracy) |

Definite errors fixed: 0. Estimate of compile confidence: high.

## embedded-sec-signature-match

| Location | Issue | Status |
|---|---|---|
| `src/scanner.rs:288-331` | Carry invariant `carry_len == min(CARRY, position)` holds by induction. Each candidate end is tested in exactly one chunk, so a match is found once and at its absolute offset. `rel` always lies in `carry ++ data` (`m <= CARRY+1`). `CARRY = 0` is handled. | OK |
| `src/scanner.rs:156-184` | Budget: truncation to `remaining`, `position <= budget`; exact budget ≠ exhausted; zero budget. | OK |
| `src/pattern.rs:84-185` | `const fn` parse valid at 1.81: no `?`, no `&mut`, no drop glue, built-in indexing guarded by the loop and length checks. | OK |
| `src/scanner.rs:339-374` | `pos_before + 1`, `end - m` and `end += 1` cannot overflow. | OK |
| `tests/matching.rs:187` | `n >= 1 && n <= 8` trips clippy `manual_range_contains` under `--all-targets -D warnings`. | FIXED: `(1..=8).contains(&n)` (lint fix; also noted in CHANGELOG) |
| `Condition`, `OffsetConstraint`, `Verdict`, `FeedStatus` | Not `#[non_exhaustive]`. Changing that would break the exhaustive match in the integration test. | OPEN (author decision) |

All test expectations were worked out again by hand, including every split point, budget cases, result vectors, LICENSE at 49 and the config magic at 10.

Definite errors fixed: 0 compile errors (1 lint fix). Estimate of compile confidence: high.

## Files edited

- `crates/embedded-sec-signature-match/tests/matching.rs` (lint fix)
- `crates/embedded-sec-signature-match/CHANGELOG.md`
- `crates/embedded-sec-{binary-regions,evidence-manifest,signature-match}/docs/validation.md` (appended "Static review (independent)")
- `reports/reviewer-13.md`
