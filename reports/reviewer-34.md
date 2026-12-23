# reviewer-34 — independent static review (wave 6)

Date: 2026-12-23. Method: reading only. No cargo, rustc, rustfmt, tests, examples or scripts were run;
no state-changing git commands. Compile statements are **estimates**.

Assigned crate: `embedded-sec-sbom-export`.

## Errors fixed: 1 (behaviour), 0 compile errors

| File | Issue | Fix |
|---|---|---|
| `src/check.rs`, `delimited_text` | `<text>` was allowed inside a description or extracted license text. `HandBuiltParser.java` in `spdx/spdx-java-tagvalue-store` throws `Found a text block inside another text block` when a later line of the text has `<text>` after its first column. One hostile description makes the official Java tools refuse the whole SBOM. | Both delimiters are now `ErrorKind::TextDelimiter`. Unit test, `tests/spdx.rs::text_delimiters`, README, design, changelog and specification invariant 3 updated. |

Documentation added: SPDX defines an optional `(email)` after a person or organization, so a supplier such as
`Example Corp (Germany)` is read as name plus email (README, limitations).

## Checked against the sources

- **CycloneDX 1.6 schema (tag `1.6`)**: top-level, `metadata`, `tools.components`, component, `hash`,
  `licenseChoice`, `organizationalEntity` and `dependency` all have `additionalProperties: false`; the writer
  uses only defined members. All 13 component types and 12 hash names match. Digest lengths fit the content
  pattern. `licenses` is one item with `expression` and `acknowledgement: declared`. `version` has
  `maxLength` 1024. The serial number is lower-cased, as the pattern requires. `uniqueItems` holds through
  the duplicate checks. Tools have no `bom-ref`, so ids stay unique.
- **SPDX 2.3**: all purposes used and all 12 checksum names are in clauses 7.24 and 7.10. No verification code
  with `FilesAnalyzed: false`. `DEPENDS_ON NONE` is an example in clause 11. Creation, package, license and
  relationship tags arrive in an order that both the Python and the Java reader accept.
- **Readers**: the Java comment filter does not drop `#` lines inside `<text>`, so text cannot hide its own
  closing delimiter.
- **Purl, ECMA-427 at `09e2953`**: clause 5.4 lists the colon among the characters that "shall not be
  percent-encoded"; `+` is not a permitted character in clause 5.2. The repository's lenient grammar is for
  parsers only and says that emitters must write the canonical form. The strict check is right for a writer.
  ABNF literals are case-insensitive, so `%2b` and `%2B` are both valid, and both are accepted.
- **Expected documents**: minimal and full documents of both formats match the emit order. The fuzz
  constant 26 = 7 + 9 + 8 + 2 is right.

## Compile risks named by the author

- `Inventory::all`: `'a` and `'_` both appear in the bounds, so edition 2021 captures both. Accepted.
- Closures for `write_list`: the signature comes from the `FnMut(&mut W, &T)` bound, so they are
  higher-ranked. `write_component` as a function item also fits.
- `check::timestamp`: the pattern has 19 elements and the separators are at indexes 4, 7, 10, 13 and 16.
- Raw strings in `src/cyclonedx.rs`: each one ends at the intended `"#`; braces are doubled only in format
  strings.
- Library calls are within Rust 1.81 (`split_first_chunk` 1.77, `split_at_checked` 1.80). `prop_assert!` was
  read in the proptest 1.12.0 source: no condition contains braces.

## Open

- No official validator has read the output.
- A leap second is accepted for SPDX `Created`; some readers may refuse it.
- The Python reader refuses single-line values that look like another token (`NONE`, a date-time, `Tool: x`).
  The README names this limitation.
- Purl type rules and the SPDX License List are not checked (documented).

Compile confidence (estimate): **high**.
