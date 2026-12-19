# Specification: embedded-sec-evidence-manifest

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED |
| Validation | NOT_RUN |
| Owner | agent-18 |

## Problem

Authorized assessments collect artifacts (firmware images, flash dumps,
capture files, logs). Chain-of-custody practice requires a manifest that lists
each artifact with its size, SHA-256 digest, acquisition time and sensitivity,
in a deterministic serialization that can itself be hashed, plus the de facto
interchange format `sha256sum` understands. On embedded collectors there is no
heap and no `serde_json`.

## Non-goals

- No hashing of artifacts (digests are caller-supplied; streaming hashing is
  the `artifact-digest` package, kept independent).
- No JSON *parsing*; only canonical JSON writing.
- No signatures, timestamps from clocks, or trusted time; time is caller-supplied.
- Not full RFC 8785 (JCS): only the subset needed (ASCII-restricted strings,
  non-negative integers ≤ 2^53−1, arrays, objects, `null`), which RFC 8785
  serializes identically.
- No BSD-tagged (`SHA256 (name) = ...`), binary-mode (` *name`) or
  backslash-escaped `sha256sum` lines; no CRLF.

## Evidence of gap

Checked 2026-12-19 via `https://crates.io/api/v1/crates?q=<terms>` (terms:
`sha256sum`, `checksum manifest`, `evidence manifest`, `canonical json`,
`json canonicalization`). Negative search results are not proof of absence.

| Crate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| uu_sha256sum | 0.13.0 | https://crates.io/crates/uu_sha256sum | uutils coreutils `sha256sum` | std CLI utility crate; crates.io `rust_version` 1.89 (> 1.81); not a no_std library | MIT |
| sha256sum | 0.2.0 | https://crates.io/crates/sha256sum | Hash a file | std file hashing only; non-standard license metadata | non-standard |
| serde_json_canonicalizer | 0.4.1 | https://crates.io/crates/serde_json_canonicalizer | RFC 8785 over `serde_json::Value` | Requires `serde_json` and allocation; no manifest model | MIT |
| olpc-cjson | 0.1.4 | https://crates.io/crates/olpc-cjson | OLPC canonical JSON `serde_json` formatter | serde_json/std based; different canonical form | MIT OR Apache-2.0 |
| prooftrail-core | 0.2.0 | https://crates.io/crates/prooftrail-core | Digests, canonical JSON, ledgers | Desktop forensic stack; not inspected for no_std; much larger scope | not inspected |

Gap: no crate found offering a bounded, allocation-free evidence manifest
model with canonical JSON writing via `core::fmt::Write`, a strict
`sha256sum` line parser/writer, and constant-time digest verification.

## Public API (sketch)

```rust,ignore
pub const FORMAT_NAME: &str = "embedded-sec-evidence-manifest";
pub const FORMAT_VERSION: u32 = 1;
pub enum ArtifactKind { FirmwareImage, FlashDump, PartitionTable, Capture, Log,
                        Configuration, Report, Other }
pub enum Sensitivity { Public, Internal, Confidential, Restricted }
pub struct Entry<'a>;   // id (file-name policy), kind, size, sha256, source, acquired_at, sensitivity
impl<'a> Entry<'a> {
    pub fn new(id: &'a str, kind, size: u64, sha256: [u8; 32]) -> Result<Self, Error>;
    pub fn with_source(self, &'a str) -> Result<Self, Error>;
    pub fn with_acquired_at(self, unix_secs: u64) -> Result<Self, Error>;
    pub fn with_sensitivity(self, Sensitivity) -> Self;
    pub fn verify(&self, size: u64, sha256: &[u8; 32]) -> Verification;
}
pub struct Manifest<'a, const N: usize>;
impl Manifest {
    pub fn new(case_id, creator_tool, created_at: u64) -> Result<Self, Error>;
    pub fn push(&mut self, Entry<'a>) -> Result<(), Error>;
    pub fn entries(&self) -> &[Entry<'a>]; pub fn find(&self, id) -> Option<&Entry<'a>>;
    pub fn verify(&self, id, size, &[u8; 32]) -> Result<Verification, Error>;
    pub fn write_canonical_json<W: fmt::Write>(&self, &mut W) -> Result<(), Error>;
    pub fn write_sha256sum<W: fmt::Write>(&self, &mut W) -> Result<(), Error>;
    #[cfg(feature = "sha2")] pub fn self_digest(&self) -> Result<[u8; 32], Error>;
}
pub struct Rfc3339(u64);  // Display, validated by Rfc3339::new
pub struct SliceWriter<'a>; // fmt::Write into &mut [u8]
pub struct ChecksumLine<'a> { line, name, sha256 }
pub struct ChecksumLines<'a>; // Iterator<Item = Result<ChecksumLine<'a>, ParseError>>
pub fn parse_sha256sum(input: &[u8]) -> ChecksumLines<'_>;
pub enum Verification { Match, SizeMismatch, DigestMismatch }
```

## Input/output formats

Canonical JSON (keys sorted by byte value, which equals RFC 8785 UTF-16 order
for ASCII keys; no insignificant whitespace; strings escaped per RFC 8785
§3.2.2.2; integers as shortest decimal; absent optionals as `null`):

```text
{"case_id":"CASE-1","created_at":"2026-12-19T00:00:00Z","creator_tool":"tool/0.1",
 "entries":[{"acquired_at":null,"id":"fw.bin","kind":"firmware_image",
 "sensitivity":"confidential","sha256":"<64 lowercase hex>","size":16,"source":null}],
 "format":"embedded-sec-evidence-manifest","version":1}
```
(line breaks added here for readability only)

`sha256sum` text line: `<64 hex>  <name>\n` (two spaces, LF).

## Invariants

- Strings are validated on construction: case/tool ids `[A-Za-z0-9._:/+-]{1,64}`;
  artifact ids (file-name policy) `[A-Za-z0-9._-]` components joined by `/`,
  1..=128 bytes, no empty/`.`/`..` components, no leading `/` or `-`;
  source descriptions printable ASCII `0x20..=0x7E`, 1..=128 bytes.
- Integers serialized to JSON are ≤ 2^53−1 (I-JSON, RFC 7493 §2.2).
- Timestamps are ≤ 253402300799 (9999-12-31T23:59:59Z).
- Entry ids are unique within a manifest.
- Writing the same manifest twice yields identical bytes.
- Parser never panics; lines > 194 bytes rejected.

## Resource limits

`Entry` ≈ 96 bytes (estimate, 32-bit targets less). `Manifest<N>` ≈
`96 * N + 48`. JSON output per entry ≈ 230 bytes + id + source. Parser state
is two `usize`. No heap, no recursion.

## Error model

`Error` (construction/serialization): `InvalidCaseId`, `InvalidToolId`,
`InvalidArtifactId`, `InvalidSource`, `TimestampOutOfRange`,
`ValueOutOfRange`, `DuplicateId`, `CapacityExceeded`, `NotFound`, `Write`.
`ParseError { line: u32, kind: ParseErrorKind }` for the line parser:
`LineTooLong`, `MissingNewline`, `EmptyLine`, `InvalidHex`, `InvalidSeparator`,
`UnsupportedEscape`, `InvalidName`, `TooManyLines`.

## Dependencies / features

| Dependency | Version | Optional | Purpose |
|---|---|---|---|
| subtle | req `2.6` (2.6.1 inspected), default-features = false | no | constant-time digest compare (`ConstantTimeEq for [u8]`) |
| sha2 | req `0.10` (0.10.9 inspected; 0.11 needs Rust 1.85+), default-features = false | yes (`sha2`) | manifest self-digest |

## Licensing rationale

Independently authored. RFC 3339, RFC 8785, RFC 7493 cited, not copied.
Civil-from-days algorithm: Howard Hinnant, "chrono-Compatible Low-Level Date
Algorithms" (http://howardhinnant.github.io/date_algorithms.html), released by
the author into the public domain; re-implemented in Rust. subtle is
BSD-3-Clause, sha2 is MIT OR Apache-2.0 (checked in local registry sources).

## Threat model

Manifest files may be tampered with or crafted: overlong lines, non-hex,
path traversal (`../`), control characters/newlines in names (line injection
into `sha256sum` output), CRLF confusion, escapes. Mitigations: strict parser,
file-name charset policy shared by writer and parser so output can never be
re-parsed differently, JSON escaping of all control characters, digest compare
in constant time (defence in depth; digests are not secrets).

## Synthetic examples

Entry `fw/app.bin`, kind firmware_image, size 16, digest bytes `0x00..=0x1F`,
case `CASE-2026-001`, tool `embedded-sec-demo/0.1`, created 1798761600 →
`2027-01-01T00:00:00Z`.

## Acceptance cases

- RFC 3339: 0, 951782400 (2000-02-29), 4107542400 (2100-03-01), 253402300799,
  253402300800 rejected.
- Canonical JSON exact string for a hand-built manifest; escape of `"`, `\`,
  control characters in source descriptions.
- sha256sum write → parse round trip; rejects uppercase? (accepted), one space,
  tab, `*`, CRLF, missing final LF, `..`, overlong line, empty line.
- Constant-time verify: match, digest mismatch, size mismatch.
- Self digest equals `Sha256::digest(canonical_json_bytes)`.

## Validation status

NOT_RUN.
