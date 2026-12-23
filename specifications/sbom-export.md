# Specification: embedded-sec-sbom-export

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE (allocation-free CycloneDX 1.6 JSON and SPDX 2.3 tag-value writers) |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-38 |
| Date checked | 2026-12-23 |

## Problem

`dependency-manifest` reads and audits dependency metadata, and `report-export` writes
generic JSON, but nothing in this repository turns a component inventory into a standard
SBOM. SBOM strings (names, descriptions, suppliers) come from third-party metadata, so a
writer must treat them as hostile: a quote must not break JSON, and a newline must not add
a tag to a line-oriented SPDX document. A half-written SBOM after a validation error is
also a hazard, because the truncated file can look like a complete small one.

## Non-goals

- No SBOM parsing, merging, diffing, signing or vulnerability matching.
- No generation of timestamps, serial numbers, namespaces or hashes: the caller supplies them.
- No SPDX JSON/RDF/YAML, SPDX 3.0, CycloneDX XML/protobuf, or versions other than 1.6 / 2.3.
- No SPDX file or snippet sections, annotations or external document references.
- No CycloneDX services, vulnerabilities, compositions, evidence or nested components.
- No SPDX License List lookup and no purl per-type rules (both need large changing tables).

## Evidence of gap

Checked 2026-12-23 with the crates.io API, repository manifests and docs.rs source pages.

| Crate | Version | License | MSRV | no_std | What it does | Missing here |
|---|---|---|---|---|---|---|
| [cyclonedx-bom](https://crates.io/crates/cyclonedx-bom) | 0.9.0 | Apache-2.0 | 1.86.0 | no: no `no_std` attribute in `lib.rs`; depends on `regex`, `xml-rs`, `uuid`, `indexmap`, `serde_json` | CycloneDX 1.3-1.7 JSON/XML read, write, validate | no_std, allocation-free, SPDX, MSRV 1.81 |
| [spdx-rs](https://crates.io/crates/spdx-rs) | 0.5.5 (2023-09-19) | MIT | none declared | no: no attribute; depends on `chrono` with `clock`, `uuid`, `log`, `nom` | SPDX models, tag-value **parser**, serde JSON | no_std, CycloneDX; the public modules are `error`, `models`, `parsers` |
| [serde-spdx](https://crates.io/crates/serde-spdx) | 0.10.0 | MIT | none declared | no: no attribute; `anyhow`, `derive_builder`, `serde_json` | serde types generated from the SPDX JSON schema | no_std, tag-value, semantic checks |
| [serde-cyclonedx](https://crates.io/crates/serde-cyclonedx) | 0.10.0 | MIT | none declared | not checked in source | serde types for CycloneDX (same repository as serde-spdx) | SPDX, semantic checks |
| [cyclonedx-rs](https://crates.io/crates/cyclonedx-rs) | 0.10.1 | MIT AND Apache-2.0 | 1.91.0 | no: no attribute; `anyhow`, `serde_json` | serde types for CycloneDX | as above |
| [cargo-cyclonedx](https://crates.io/crates/cargo-cyclonedx) | 0.5.10 | Apache-2.0 | 1.86.0 | host CLI | SBOM of a Cargo project | a library over a supplied inventory |
| [cargo-sbom](https://crates.io/crates/cargo-sbom) | 0.10.0 | MIT | none declared | host CLI (`cargo_metadata`, `clap`) | SPDX/CycloneDX JSON of a Cargo project | a library over a supplied inventory |
| [patina_sbom](https://crates.io/crates/patina_sbom) | 0.2.0 | Apache-2.0 | 1.95 | yes, with `alloc` | publishes an SBOM **ACPI table** under UEFI | writes no SBOM document format |
| [purl](https://crates.io/crates/purl) | 0.2.0 | MIT | none declared | no attribute found | purl parse/format | no_std; only a syntax check is needed |
| [packageurl](https://crates.io/crates/packageurl) | 0.7.1 | MIT | 1.87.0 | no attribute found | purl parse/format | no_std, MSRV |
| [purl-ecma427](https://crates.io/crates/purl-ecma427) | 0.1.1 (2026-12-20) | MIT | 1.85 | no attribute found | ECMA-427 purl with type definitions | no_std, MSRV |

Manifests and sources read:
<https://github.com/CycloneDX/cyclonedx-rust-cargo/blob/main/cyclonedx-bom/Cargo.toml>,
<https://github.com/doubleopen-project/spdx-rs/blob/main/Cargo.toml>,
<https://github.com/psastras/sbom-rs/tree/main/serde-spdx>,
<https://github.com/psastras/sbom-rs/tree/main/cargo-sbom>, and the docs.rs source views of
the listed versions. Licences are crates.io metadata; licence files were not opened.

Searches: "sbom", "sbom no_std", "sbom embedded", "cyclonedx", "spdx", "spdx tag-value",
"purl". No allocation-free writer for either format was found. Only the first 30 results of
each query were read; a negative search result is not proof of absence.

**Decision: CREATE.** Every library candidate needs `std`, and none covers both formats.
On a host with `std`, `cyclonedx-bom` is the better choice for full CycloneDX support.

## Public API

```rust,ignore
pub struct Inventory<'a> { pub root: Component<'a>, pub components: &'a [Component<'a>], pub dependencies: &'a [Dependency<'a>] }
pub struct Component<'a> { id, kind, name, version, supplier, description, license, purl, checksums }
pub struct Dependency<'a> { pub component: &'a str, pub depends_on: &'a [&'a str] }
pub enum License<'a> { NoAssertion, None, Expression(&'a str) }
pub enum Supplier<'a> { Organization(&'a str), Person(&'a str) }
pub struct Checksum<'a> { pub algorithm: HashAlgorithm, pub hex: &'a str }

pub struct CycloneDx<'a>;      // new(&Inventory).with_{timestamp,serial_number,bom_version,tools}
pub struct SpdxTagValue<'a>;   // new(&Inventory, SpdxHeader).with_extracted_licenses(..)
// both: validate(&self) -> Result<(), Error>; write_to<W: fmt::Write + ?Sized>(&self, &mut W) -> Result<(), Error>

pub struct SpdxId<'a>;         // sanitised SPDXRef- identifier, Display + Eq on the sanitised form
pub fn check_purl(&str) -> Result<(), PurlError>;
pub struct Error { pub kind: ErrorKind, pub location: Location }
```

## Input/output formats

Sources: CycloneDX 1.6 JSON schema (tag `1.6`,
<https://github.com/CycloneDX/specification/blob/1.6/schema/bom-1.6.schema.json>, reference
<https://cyclonedx.org/docs/1.6/json/>); SPDX 2.3
(<https://spdx.github.io/spdx-spec/v2.3/>, sources at tag `v2.3`); purl specification
ECMA-427 clause 5 and Annex C
(<https://github.com/package-url/purl-spec/tree/main/docs/specification/standard>, commit
`09e2953`); RFC 8259 section 7; RFC 3339 section 5.6; RFC 3986 section 2.

| Inventory | CycloneDX 1.6 JSON | SPDX 2.3 tag-value |
|---|---|---|
| `root` | `metadata.component` | package plus `SPDXRef-DOCUMENT DESCRIBES` (Table 68) |
| `id` | `bom-ref`, verbatim | `SPDXID: SPDXRef-<sanitised>` (7.2) |
| `kind` | `type` | `PrimaryPackagePurpose` (7.24); kinds with no equivalent become `OTHER` |
| `supplier` | `supplier.name` | `PackageSupplier` (7.5), `NOASSERTION` when unknown |
| `description` | `description` | `PackageDescription: <text>..</text>` (7.19) |
| `license` | one `expression`, `acknowledgement: declared` | `PackageLicenseDeclared` (7.15) |
| `purl` | `purl` | `ExternalRef: PACKAGE-MANAGER purl ..` (7.21, F.3.5) |
| `checksums` | `hashes` | `PackageChecksum` (7.10) |
| dependency with targets | `dependsOn` | one `DEPENDS_ON` per target (clause 11) |
| dependency without targets | `dependsOn: []` | `DEPENDS_ON NONE` |
| no dependency record | nothing (unknown) | nothing (no assertion) |

`PackageDownloadLocation` is mandatory and always `NOASSERTION`. `FilesAnalyzed` is always
`false`, so 7.9 forbids a verification code. The concluded licence and the copyright text are
omitted, which 7.13 and 7.17 define as equivalent to `NOASSERTION`.

## Invariants

1. The whole document is validated before the first byte reaches the sink. After a validation
   error the sink is untouched. Only a failing sink can leave partial output.
2. Output is a pure function of the input: caller order is kept, nothing is sorted, read from
   a clock or randomised.
3. SPDX output has exactly the tags the writer intends. Single-line fields reject every line
   terminator, every other control character, and `<text>` / `</text>` in any letter case.
   `<text>` is used only for fields the specification describes as multi-line
   (`PackageDescription`, `ExtractedText`). The format has no escape for an embedded
   `</text>`, and the SPDX Java reader refuses a document with a `<text>` on a later line of
   such a text, so both are errors there.
4. SPDX identifiers use only `[A-Za-z0-9.-]`. Each other character becomes one `-`. Two ids
   that sanitise to the same text are an error, never a silent rename.
5. Every dependency end names a component in the inventory.

## Resource limits

No heap, no recursion. Validation is O(n^2) in the number of components and O(n) per
dependency edge; it uses no scratch memory. The caller's slices bound all work.

## Error model

`Error { kind, location }` is `Copy`. `Location` names the document, root, component,
dependency, extracted licence, creator or tool by index. `ErrorKind::Write` is the only kind
that can follow partial output.

## Dependencies / features

No runtime dependency. `alloc` and `std` exist for template parity and change nothing.
Dev: `proptest`, `serde_json`. Fuzz: `libfuzzer-sys`, `serde_json`.

## Licensing rationale

New code written from the specifications above, MIT OR Apache-2.0. No text or code was
copied from the crates listed. The `tools-python` tag-value lexer (Apache-2.0) was read to
learn how a real reader splits lines; no code was taken.

## Threat model

- Attacker controls component metadata: covered by invariants 1, 3 and 4 and JSON escaping.
- Attacker controls ids to merge two components: collision and duplicate detection.
- Large inventories: quadratic validation time. Callers limit the component count.
- Untrue but well-formed content (wrong hash, wrong supplier): out of scope.
- Unicode look-alikes and bidirectional controls in names: passed through; see limitations.

## Synthetic examples

`tests/cyclonedx.rs` and `tests/spdx.rs` contain complete expected documents for an invented
firmware (`sensor-fw`) and invented suppliers.

## Acceptance cases

1. Exact expected output for a minimal and a full inventory in both formats.
2. Hostile strings: escaped in JSON; rejected or delimited in tag-value.
3. Id sanitising, reserved `SPDXRef-DOCUMENT`, duplicates and collisions.
4. Valid and invalid purls, licence expressions, hashes, timestamps, UUIDs, namespaces.
5. Unknown and duplicate dependency references.
6. A sink failing after N bytes, for every N: `ErrorKind::Write` and a prefix of the document.
7. Any validation error: nothing written.
8. Properties: JSON always parses with `serde_json`; tag-value has exactly the expected tags.

## Validation status
NOT_RUN.
