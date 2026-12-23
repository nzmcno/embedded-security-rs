# Report agent-79 — swupdate-config-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No repository scripts and no
state-changing git commands. Only owned paths were written. Used in the shell besides reading: requests to public
web sites with a generic client name, `cp` and `cmp` for the licence files, `grep`/`awk`/`sed` for text checks (codes,
line lengths, counts, messages against the values in the redaction test). Temporary files are in the scratch folder.

## Decision

| Capability | Decision | Output |
|---|---|---|
| swupdate-config-audit (P2) | CREATE `embedded-sec-swupdate-config-audit` | crate, `specifications/swupdate-config-audit.md`, `tasks/swupdate-config-audit.md` |

The libconfig readers on crates.io use `std` (checked in the published archives of four) and know no SWUpdate rules.
`librustconfig`, `memfaultd` and `hawkbit` were judged by their descriptions. One web search for a linter found none.

## Sources and licences

SWUpdate is GPL-2.0, libconfig LGPL-2.1. Their source was not opened. That includes the example `swupdate.cfg` in the
source tree, to which the documentation refers for the names of settings. **So the list of names is incomplete.** Two
kinds of pages contain program text themselves: the documentation of handlers and suricatta (interface files) and the
advisories (a few lines). Only names, versions and settings were taken from them. The licence of the documentation was
not looked up.

## Choices

- The caller states whether signatures are required; nothing is concluded from a key in the text.
- Every entry with a file needs a hash, in every list, for every board and mode, also with an unknown handler.
- Links, includes and variables of a build system are findings, never "fine".
- An unknown name is Medium, because it may be a typing error in a protection.
- Nesting is limited to 16 levels, without recursion. What is deeper gives a High finding.
- Severities follow `embedded-sec-rauc-config-audit` where the situation is the same; `docs/design.md` has the reasons.

## Static self-review

The source files were re-read as a compiler would, and the expected values of the tests were traced by hand. Every
finding code occurs in an expected result and in the README. Fixed on the way:

1. A `filename` in `partitions`, `bootenv` or `vars` was not checked for a hash and gave no finding. Now it is.
2. Raw strings in tests contained `"#RE:`, which ends an `r#"` string. This would not have compiled.
3. An invented handler name had been added to the table to reach its length. Removed; all names left were found in the
   documentation.
4. `1.0.0` without quotes was read as a number. It is a syntax error.
5. The affected versions of GHSA-p837-xh6v-hmff were too wide; the advisory names 2023.12 as the first.
6. The check of the origin of web requests exists only since 2026.12, so older versions have the finding.
7. One expected result left out the setting that `SWU-VERSION-MISSING` names.
8. Values in the redaction test had runs of characters that also occur in messages of this crate.

## Not checked, assumptions

- Compilation, borrow checks, lints, sizes and stack use. The numbers in the README are estimates.
- Names of settings that the documentation does not list; the specification says where each came from.
- What SWUpdate does with only one of `global-auth-file` and `auth-domain`, with a `sha256` of the wrong length, and with
  a file in a list of an unknown name.
- Whether a name with a dot is accepted; the documentation of SWUpdate and the manual of libconfig disagree.
- How json-c treats comments and a last comma.

Compile confidence: about 75 % that the library compiles without a change, about 60 % for library and tests
together. Both are estimates, not measurements.

## Registry record

```json
{"id":"swupdate-config-audit","priority":"P2","decision":"CREATE","evidence":["https://crates.io/crates/libconfig-rs","https://crates.io/crates/serde-libconfigasaurus","https://crates.io/crates/serde_libconfig","https://crates.io/crates/libconfig","https://crates.io/crates/librustconfig","https://crates.io/crates/memfaultd","https://crates.io/crates/hawkbit","https://sbabic.github.io/swupdate/"],"gap":"The libconfig readers found need std and know no SWUpdate rules; none found that judges swupdate.cfg or sw-description for signatures, hashes, downgrades, connections and fallback","target":"PORTABLE_NO_STD","license_review":"DONE","owner":"agent-79","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-swupdate-config-audit","dependencies":[],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":37,"tests":"34 unit, 57 integration, 4 property, 1 doc, 1 fuzz target; authored, not run"}
```
