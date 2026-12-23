# Report agent-38 — sbom-export

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No
state-changing git commands. Only owned paths were written.

## Decision

| Capability | Decision | Output |
|---|---|---|
| sbom-export (P2) | CREATE `embedded-sec-sbom-export` | crate, `specifications/sbom-export.md`, `tasks/sbom-export.md` |

Every library candidate needs `std`, and none covers both formats. The table with versions,
licences, MSRV and no_std evidence is in the specification.

## Sources read

- CycloneDX 1.6 JSON schema at tag `1.6`, and three of its valid example files.
- SPDX 2.3 clauses 4-7, 10, 11 and Annexes D and F, from the `v2.3` tag.
- purl clause 5, Annex C (ABNF), the cargo type definition and the general test file, at commit
  `09e2953` of `package-url/purl-spec`.
- RFC 3339 section 5.6. RFC 8259 and RFC 3986 rules were written from knowledge.
- The `spdx-tools` Python tag-value lexer, to see how a real reader splits lines. No code taken.

## Choices the specifications leave open

- An embedded `</text>` is an error, because SPDX defines no escape.
- Id collisions after sanitising are errors; there is no automatic suffix.
- Line breaks include VT, FF, U+001C-U+001E, U+0085, U+2028 and U+2029.
- Purls must be canonical: raw `+` and encoded `%3A` are refused (clause 5.4).
- `LicenseRef-` in SPDX output needs an extracted license text (clause 10); this added
  `ExtractedLicense` to the API.
- Only the twelve hash algorithms that both formats define. BLAKE3 is fixed at 256 bits.

## Static self-review

Read as compiler and reviewer: imports, lifetimes, raw-string terminators (`"#`) in every JSON
fragment, format-string braces, const-context builders and promotion of `&[..]` in test
constants, temporaries (E0716), closure signatures of `write_list`, exhaustive matches, MSRV
of each library call. proptest and serde_json API use was compared with local registry source
(1.12.0 and 1.0.157). Expected documents were derived by hand from the emit order.

Fixes made during review:

1. `tests/properties.rs`: strategies were `impl Strategy` where the helper needed `Clone`;
   now `BoxedStrategy`.
2. `src/model.rs` tests: gave a closure an explicit return type to avoid an ambiguous `Result`.
3. README `Component` size estimate corrected; validator command lines corrected against the
   tools' READMEs.

## Unresolved issues / assumptions

- Nothing compiled. Highest-risk constructs: `impl Iterator<..Component<'a>> + '_` in
  `Inventory::all`, higher-ranked closures passed to `write_list`, and the 19-element array
  pattern in `check::timestamp`.
- No official validator has read the output. Commands are in `docs/validation.md`.
- Purl type rules and the SPDX License List are not checked.
- A leap second is accepted at 23:59:60 UTC on any date.
- Licences of the compared crates are from crates.io metadata or manifests; licence files were
  not opened. `serde-cyclonedx` source was not checked for no_std.
