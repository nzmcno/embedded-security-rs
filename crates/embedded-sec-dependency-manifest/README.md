# embedded-sec-dependency-manifest

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free supply-chain checks over **supplied** dependency metadata:

- a line-oriented reader for the precisely documented TOML subset Cargo writes in
  `Cargo.lock` (`LockReader`, `PackageTable<N>`);
- an SPDX license expression parser (SPDX 2.3 Annex D: `AND`/`OR`/`WITH`, parentheses,
  `+`, `LicenseRef-`, `DocumentRef-`) with bounded depth and token count, evaluated
  against caller allow/deny lists (`LicenseExpression<N>`, `LicensePolicy`);
- policy findings: duplicate versions, git/local/other sources, disallowed registries,
  missing checksums, caller-listed yanked releases, denied/not-allowed/unknown/missing/
  unparseable licenses.

Nothing is fetched: yanked data, license texts and allow lists come from the caller.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD (typical use: host tooling, CI, or on-device SBOM checks) |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Runtime dependencies | none |

## Example

```rust,ignore
use embedded_sec_dependency_manifest::*;

let mut table: PackageTable<'_, 256> = PackageTable::new();
table.load(lockfile_bytes, &LockLimits::DEFAULT)?;
let mut findings: FindingBuffer<'_, 64> = FindingBuffer::new();
audit_lock(table.packages(), &LockPolicy::DEFAULT, &mut findings);

let allow: &[&[u8]] = &[b"MIT", b"Apache-2.0"];
let expr: LicenseExpression<'_, 16> =
    LicenseExpression::parse(b"MIT OR Apache-2.0", &SpdxLimits::DEFAULT)?;
assert_eq!(expr.evaluate(&LicensePolicy::new(allow, &[])), LicenseVerdict::Allowed);
```

See `examples/audit_lockfile.rs`.

## Supported Cargo.lock subset

Blank lines and `#` comments; `[[package]]` stanzas, and the old `[root]` table, which
Cargo still reads as a package; other headers start ignored
sections (still syntax-checked); `key = value` with bare keys and values that are basic
strings **without escapes**, decimal integers, booleans, or (multi-line) arrays of such
strings; optional trailing `# comment`. Everything else (literal/multi-line strings,
escapes, inline tables, dotted/quoted keys, floats, dates) is rejected with
`LockErrorKind::UnsupportedSyntax` and a line number. Interpreted keys: root `version`;
package `name`, `version`, `source`, `checksum`, `dependencies` (counted).
The root `version` (lockfile format) must be the integer `3` or `4` and appear once;
anything else is rejected with `LockErrorKind::UnsupportedFormatVersion` (fail closed,
as Cargo does for lockfile versions it does not understand). Files without a root
`version` (formats v1/v2) are read as before.
Format-v1 lockfiles keep checksums in a `[metadata]` table whose keys are quoted
(`"checksum name version (source)" = "..."`); quoted keys are outside the subset, so
such files are rejected with `UnsupportedSyntax`. `LockPolicy::require_registry_checksum`
can be disabled for package records built by other means (`LockPackage::new`).

## Resource use (estimates, not measurements)

| Item | Bound / size (32-bit) |
|---|---|
| `LockPackage` | ≈ 44 bytes; `PackageTable<N>` ≈ 44·N + 16 |
| Lock reader defaults | lines ≤ 1024 B, ≤ 200 000 lines, ≤ 4096 packages, ≤ 1024 array items |
| `LicenseExpression<N>` | ≈ 32·N + 4; `evaluate` uses an N-byte verdict stack |
| SPDX defaults | ≤ 64 tokens, depth ≤ 16 (hard cap 32), uppercase operators only |
| `audit_licenses` | one `LicenseExpression<64>` on the stack (≈ 2 KiB) |
| `audit_lock` | O(n²) name comparisons, no memory |

## Limitations

- Not a TOML parser; version strings and checksums are not validated.
- A package without `source` is read as local. If the workspace has no such path
  dependency, Cargo drops the entry and resolves the package again, so the build can use
  a source that is not in the file. `LockPolicy::DEFAULT` does not report local packages:
  use `with_report_local(true)`, and build with `cargo build --locked`.
- `[[patch.unused]]` entries are ignored; Cargo does not build them.
- Some lock files that Cargo rejects are accepted, for example missing commas in an array.
  A byte order mark, which Cargo accepts, is an error here.
- No dependency graph resolution; `dependencies` entries are only counted.
- License ids are matched by caller lists; no embedded SPDX license list.
- `WITH` exceptions on `LicenseRef-` are accepted syntactically.
- Operators are recognised only in upper case by default (`AND`/`OR`/`WITH`, SPDX 2.3
  D.2 case-sensitive matching). The all-lowercase forms that SPDX 3.0.1 Annex B also
  permits are accepted with `SpdxLimits::DEFAULT.with_lowercase_operators(true)`.
  Mixed case is never an operator.
- A word equal to `AND`/`OR`/`WITH` ignoring case that is not an operator in the chosen
  mode (`and` in strict mode, `Or`, `AND+`) is rejected with
  `SpdxError::OperatorAsIdentifier`; it is never read as a license id (SPDX license ids
  come from the SPDX License List, which has no such entries).
- `DocumentRef-x:LicenseRef-y` is evaluated by its `LicenseRef-y` part only.
- CycloneDX / SPDX document parsing is future work.

## Reused crates vs. new code

All new code; no runtime dependencies. Considered and not reused (2026-12-19):
`cargo-lock` 11.1.0 (std, MSRV 1.85), `spdx` 0.13.8 (alloc, MSRV 1.85),
`spdx-expression` 0.5.2 (std), `cyclonedx-bom` 0.9.0 (std, MSRV 1.86).

## License

Licensed under either of MIT or Apache-2.0 at your option.
