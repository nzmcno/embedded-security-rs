# Design

`../../../specifications/sbom-export.md` is the authoritative specification: gap evidence,
field mapping, invariants, error and threat model. This file records why the code looks the
way it does.

## Structure

| Module | Role |
|---|---|
| `model` | Inventory types and the checks both formats share |
| `check` | Text, hash, UUID, timestamp and URI checks |
| `license`, `purl`, `id` | SPDX expressions, purl grammar, SPDX identifiers |
| `json` | RFC 8259 string escaping |
| `cyclonedx`, `spdx` | One writer each: `validate`, then `emit` |

## Decisions

- **Validate, then emit.** `emit` returns only `fmt::Error`, so by its type it cannot report a
  validation problem half-way.
- **Reject `</text>`.** SPDX 2.3 defines no escape. Changing the text silently would make the
  SBOM say something its source did not say, so the caller decides.
- **Reject `<text>` inside multi-line text too.** The SPDX Java reader (`HandBuiltParser` in
  `spdx-java-tagvalue-store`) refuses the document if a later line of the text contains it.
- **Broad line-break set.** SPDX does not define line terminators. Readers based on Unicode
  line splitting also break on VT, FF, U+001C-U+001E, U+0085, U+2028 and U+2029.
- **Case-insensitive delimiter check.** SPDX tags are case-sensitive. The wider check costs
  nothing useful and also protects against lenient readers.
- **Collisions are errors.** Adding a numeric suffix would make an identifier depend on the
  other components, and ids would change between releases.
- **Quadratic comparison.** Detecting duplicates faster needs scratch memory from the caller,
  which is not worth the larger API for firmware-sized inventories.
- **Only hash algorithms both formats define.** No algorithm can then fail in one writer.
- **Strict purls.** CycloneDX 1.6 requires a valid purl. Accepting a raw `+` would move the
  failure to the consumer.
- **`LicenseRef-` needs a text.** SPDX clause 10 requires a section for each one.
- **No path dependency.** `report-export` has a general JSON writer and `dependency-manifest`
  a license evaluator. This crate needs only string escaping and a syntax check, and packages
  here stay independent (`standards/architecture.md`).

## Resource limits (estimates)

See README. There are no const generics; the caller's slices are the only capacity.

## Open questions

- Should there be a lenient purl mode? Many generators write a raw `+` in versions.
- Is a caller-supplied download location needed? SPDX always gets `NOASSERTION` now.
