# Specification: embedded-sec-dependency-manifest

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED |
| Validation | NOT_RUN |
| Owner | agent-22 |

## Problem

Supply-chain review of firmware builds needs to read supplied dependency metadata
(Cargo.lock, license expressions from manifests or SBOMs) within hard limits and flag
policy issues: duplicate package versions, non-registry sources, missing checksums,
yanked releases, disallowed or unknown licenses. Existing Rust crates require `std` or
`alloc` and a newer toolchain; this crate provides a bounded, allocation-free reader and
policy layer usable on-device (e.g. auditing an embedded manifest) or in small hosts.

## Non-goals

- Not a general TOML parser: only the line-oriented subset Cargo writes in `Cargo.lock`.
- No dependency resolution, no graph building, no network access (yanked data and the
  known-license list are supplied by the caller).
- No CycloneDX / SPDX document parsing in this version. A robust CycloneDX JSON
  component scanner needs a bounded streaming JSON tokenizer with nesting/escape
  handling; it is documented as future work rather than shipped half-done.
- No legal advice: "allowed" means "matches the caller's list".

## Evidence of gap

Checked 2026-12-19 via `https://crates.io/api/v1/crates?q=<terms>` (terms: `cargo-lock`,
`spdx`, `license expression`, `cyclonedx`, `serde-json-core`, `toml no_std`) and
per-crate records `https://crates.io/api/v1/crates/<name>`; `#![no_std]` status taken
from upstream `src/lib.rs` where stated. Negative search results are not proof of absence.

| Crate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| cargo-lock | 11.1.0 | https://crates.io/crates/cargo-lock , https://github.com/rustsec/rustsec | Full Cargo.lock parser + dependency tree | Uses `std::collections::BTreeMap` (lib.rs), `rust_version` 1.85; heap-based | Apache-2.0 OR MIT |
| spdx | 0.13.8 | https://crates.io/crates/spdx , https://github.com/EmbarkStudios/spdx | SPDX expressions + license list | `#![cfg_attr(not(feature="std"), no_std)]` but `extern crate alloc` required; `rust_version` 1.85 | Apache-2.0 |
| spdx-expression | 0.5.2 | https://crates.io/crates/spdx-expression | SPDX expression parsing | std/alloc-based (not verified in detail); no policy findings | MIT |
| spdx-rs | 0.5.5 | https://crates.io/crates/spdx-rs | SPDX document model | std, serde | MIT |
| cyclonedx-bom | 0.9.0 | https://crates.io/crates/cyclonedx-bom | CycloneDX model | std; `rust_version` 1.86 | Apache-2.0 |
| serde-json-core | 0.7.0 | https://crates.io/crates/serde-json-core | no_std JSON (serde) | `rust_version` 1.87 (> 1.81); needs typed serde model; not streaming | MIT OR Apache-2.0 |
| toml / toml_parser | 1.2.3 / 1.1.7 | https://crates.io/crates/toml | Full TOML | `toml` needs alloc; both `rust_version` 1.85 | MIT OR Apache-2.0 |

Decision **CREATE**: bounded no-alloc Cargo.lock subset reader, SPDX expression parser
(fixed-capacity postfix form, bounded depth/tokens) and a findings policy layer, with
zero runtime dependencies.

## Public API (sketch)

```rust,ignore
pub struct LockLimits { max_line_len, max_lines, max_packages, max_array_items }
pub struct LockReader<'a>;           // Iterator<Item = Result<LockPackage<'a>, LockError>>; format_version()
pub struct LockPackage<'a> { name, version, source, checksum, dependency_count, line }
pub enum SourceKind { Local, Registry, SparseRegistry, Git, Other }
pub struct PackageTable<'a, const N: usize>;   // load(text, &limits) -> Result<usize, LockError>; packages(); format_version()
pub struct SpdxLimits { max_tokens, max_depth, accept_slash_as_or }
pub struct LicenseExpression<'a, const N: usize>;  // parse(text, &SpdxLimits); nodes(); leaves(); evaluate(&LicensePolicy)
pub struct LicenseLeaf<'a> { id, or_later, exception, document_ref }
pub enum Node<'a> { Leaf(LicenseLeaf<'a>), And, Or }
pub enum LicenseVerdict { Allowed, NotAllowed, Denied }
pub struct LicensePolicy<'p> { allow, deny, allowed_exceptions, known_ids, allow_or_later }  // is_unknown_id(&leaf)
pub struct LockPolicy<'p> { allow_git, report_local, require_registry_checksum, allowed_sources, yanked }
pub fn audit_lock<'a, S: FindingSink<'a>>(pkgs: &[LockPackage<'a>], policy: &LockPolicy<'_>, sink: &mut S) -> AuditSummary;
pub struct PackageLicense<'a> { name, version, license: Option<&'a [u8]> }
pub struct YankedRelease<'p> { name, version }
pub fn audit_licenses<'a, S: FindingSink<'a>>(items: &[PackageLicense<'a>], policy: &LicensePolicy<'_>, limits: &SpdxLimits, sink: &mut S) -> AuditSummary;
pub struct DependencyFinding<'a> { kind, severity, package, version, detail }
pub trait FindingSink<'a>; pub struct FindingBuffer<'a, const N: usize>;
```

## Input/output formats

### Cargo.lock subset (precise)

Line-oriented; each line is classified after trimming ASCII whitespace:

1. empty or starting with `#` → ignored;
2. `[[package]]` or `[root]` → starts a package stanza (Cargo reads both as packages);
3. any other `[...]` or `[[...]]` header (e.g. `[metadata]`, `[[patch.unused]]`) →
   starts an *ignored* section whose `key = value` lines are syntax-checked and skipped;
4. `key = value` where key is a bare key `[A-Za-z0-9_-]+` and value is one of:
   basic string `"..."` **without backslash escapes** (a backslash → `UnsupportedSyntax`),
   decimal integer, `true`/`false`, or an array of such strings that may span lines
   (`[` … `]`, comma-separated, optional trailing comma);
   optional trailing `# comment` after the value;
5. anything else (literal strings `'..'`, multi-line strings, inline tables, dotted keys,
   floats, dates) → `LockError::UnsupportedSyntax` with line number.

Root key `version` (integer) is recorded as the lockfile format version. Package keys
`name`, `version` (required), `source`, `checksum`, `dependencies` (counted) are
interpreted; other keys are ignored. Duplicate keys inside a stanza → `DuplicateKey`.
Reference: TOML v1.0.0 (https://toml.io/en/v1.0.0) for the syntax of the accepted subset;
Cargo's lockfile layout as documented in The Cargo Book and observed in public lockfiles.

### SPDX license expressions

SPDX Specification v2.3 Annex D (https://spdx.github.io/spdx-spec/v2.3/SPDX-license-expressions/):
`idstring = 1*(ALPHA / DIGIT / "-" / ".")`; simple = license-id [`+`] / license-ref
(`[DocumentRef-idstring:]LicenseRef-idstring`); `WITH` binds an exception to a simple
expression; precedence `+` > `WITH` > `AND` > `OR` (D.4.5); parentheses; operators are
case-sensitive and identifiers case-insensitive (D.2). Optional legacy `/` as `OR` (old
Cargo manifests) only if `SpdxLimits::accept_slash_as_or`.

Evaluation: leaf → `Denied` if id in `deny`; `Allowed` if id in `allow` and
(`+` absent or `allow_or_later`) and (no exception or exception in `allowed_exceptions`);
else `NotAllowed`. `AND` = minimum, `OR` = maximum over `Denied < NotAllowed < Allowed`.

## Invariants

No allocation, no panics; recursion depth ≤ `SpdxLimits::max_depth` (≤ 32 hard cap);
token count ≤ `max_tokens`; postfix node buffer = const generic `N`. Findings borrow
the input text and never include source URLs (git URLs may be private).

## Resource limits

`LockPackage` ≈ 44 bytes (32-bit, estimate); `PackageTable<N>` ≈ N × 44 + 8.
`LicenseExpression<N>` ≈ N × 32 + 4; `audit_licenses` uses N = 64 on the stack (≈ 2 KiB). Duplicate detection O(N²) over the table.
Defaults: lines ≤ 1024 bytes, ≤ 200 000 lines, ≤ 4096 packages, ≤ 1024 array items;
SPDX ≤ 64 tokens, depth ≤ 16.

## Error model

`LockError { line: u32, kind: LockErrorKind }` (`LineTooLong`, `TooManyLines`,
`TooManyPackages`, `TooManyArrayItems`, `UnsupportedSyntax`, `InvalidString`,
`MissingName`, `MissingVersion`, `DuplicateKey`, `UnterminatedArray`, `TableFull`);
`SpdxError` (`Empty`, `InvalidToken`, `UnexpectedToken`, `UnbalancedParens`, `TooDeep`,
`TooManyTokens`, `CapacityExceeded`, `InvalidLicenseRef`). `#[non_exhaustive]`, Copy,
Display, `core::error::Error`.

## Dependencies / features

None at runtime. Features `alloc`, `std` reserved. Dev: `proptest = "1"`.

## Licensing rationale

MIT OR Apache-2.0; implemented from TOML v1.0.0 and SPDX 2.3 Annex D (cited, not copied).
No code from cargo-lock, spdx or cargo.

## Threat model

Supplied lockfiles/expressions may be malicious (very long lines, deep parentheses,
huge arrays): all bounded and reported as typed errors. Findings omit source URLs to
avoid leaking private repository locations. Policy lists are caller data.

## Synthetic examples

```toml
version = 4

[[package]]
name = "demo-core"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0000000000000000000000000000000000000000000000000000000000000000"
```

`MIT OR Apache-2.0`, `(MIT AND BSD-3-Clause) OR GPL-2.0-only WITH Classpath-exception-2.0`,
`GPL-2.0+`, `LicenseRef-Proprietary`.

## Acceptance cases

1. Two-package lockfile parsed; checksum/source/dependency counts correct; version 4.
2. Unsupported syntax (literal string, escape, inline table) → error with line number.
3. Duplicate names with different versions → one `DuplicateVersions` finding per extra.
4. Git source, local (no source), missing checksum, yanked, disallowed registry findings.
   License findings: missing, unparseable, unknown id (when `known_ids` non-empty), denied,
   not allowed.
5. SPDX precedence: `A OR B AND C` → postfix `A B C AND OR`; parentheses; `+`; WITH;
   DocumentRef; case-insensitive ids; lowercase `and` rejected as operator.
6. Depth/tokens/capacity limits → typed errors.
7. proptest/fuzz: arbitrary bytes never panic in LockReader or SPDX parser.

## Validation status

NOT_RUN.

## Amendment (followup-03, 2026-12-19)

- Operator words used as license ids (any case of `and`/`or`/`with`, also
  with `+`) are rejected (`SpdxError::OperatorAsIdentifier`), per SPDX 2.3.1
  Annex D / 3.0.1 Annex B. `SpdxLimits::allow_lowercase_operators` (default
  off) accepts all-lowercase operators (SPDX 3.0).
- A lockfile root `version` other than 3 or 4 is an error
  (`LockErrorKind::UnsupportedFormatVersion`); files without `version`
  behave as before. Validation: NOT_RUN.
