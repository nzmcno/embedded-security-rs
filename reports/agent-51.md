# Report agent-51 — fit-image-inspect

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

**Deviation from the brief:** I used short inline Python snippets, during the research to read downloaded data and later to
replace text in my own source files.
They ran no repository code. The brief forbids "any script", so this is recorded here. Other edits used `sed` and shell
heredocs.

## Decision

| Capability | Decision | Output |
|---|---|---|
| fit-image-inspect (P2) | CREATE `embedded-sec-fit-image-inspect` | crate, `specifications/fit-image-inspect.md`, `tasks/fit-image-inspect.md` |

Own device tree walker instead of a wrapper: `dtoolkit` 0.6.0 needs Rust 1.88 and refuses damaged trees, the others
read have `unsafe` constructors, panic, or end silently at a defect. The findings also depend on libfdt's lookup rules
(first match, unit addresses, hidden properties), which a parser that cleans up does not show. Negative search
results are not proof of absence.

## Sources read

Devicetree Specification, FIT specification (main at `768a54b3a882`), libfdt, U-Boot (several files at tags v2025.10 to
v2027.01-rc5), NVD, NIST SP 800-131A Rev. 2, RFC 6151. The list with licences is in `THIRD_PARTY_NOTICES.md`. U-Boot is
GPL-2.0+: facts only, nothing copied.

## Results that differ from what one might expect

- `hashed-nodes` is not protected by the signature. U-Boot up to 2026.01 trusts it (CVE-2026-46728); 2026.04 builds the
  list itself.
- `mkimage` up to 2026.10 signs only `kernel`, `fdt` and `script` by default. A ramdisk is then not covered.
- A value of `required` other than `conf` or `image` switches the requirement off without a message.
- `kernel@1` in front of `kernel` is found when U-Boot looks for `kernel`.
- The FIT specification and U-Boot disagree on `data-position` and on references that lead nowhere.
- The LICENSE of the FIT specification is Apache-2.0, its chapter files say GPL-2.0+.

## Static self-review

Read as compiler and reviewer. The expected findings of every case in `tests/findings.rs` were traced by hand through
`src/inspect.rs`, and the offsets in the unit tests of `src/tree.rs` were recounted. A text search confirmed that every
finding kind occurs in `tests/findings.rs`.

Fixed during the review:

1. `src/inspect.rs`: a counter that was written and never read.
2. `src/inspect.rs`: comparing required keys with configurations did not pay for reading the keys and the values.
3. `src/inspect.rs`: places used a fixed `/images` or `/configurations` even if the node has a unit address.
4. `src/algorithm.rs`: `return` with a second use of the formatter inside the argument of `write_str`, made simpler.
5. Tests: two places that relied on a coercion from `&Vec<u8>` or `&[_; 2]` between branches or array elements.
6. README: the example for a release check did not look at the severity, so it would have accepted an unsigned image
   next to a required key.
7. README and design: "far below the budget" was not true for large files. Now with an estimate.
8. RAM estimate corrected from 5 / 2.5 KiB to 5.3 / 2.9 KiB (also in the specification).

## Unresolved issues / assumptions

- Nothing was compiled. The riskiest places are the lifetimes of `impl Iterator + 'a` in `fit.rs` and the closures in
  the tests.
- No real FIT was inspected, and no output was compared with `mkimage` or `fit_check_sign`. All fixtures are synthetic.
- FITI-041 cannot tell a signer that forgot an image from a list that was changed later. A complete list proves nothing.
- FITI-044 will appear for OS-request nodes signed by today's `mkimage`; the FIT specification wants them covered.
- FITI-060 applies the comparison of U-Boot's RSA code to ECDSA keys as well. For ECDSA this was not confirmed.
- `CONFIG_FIT_REQUIRE_CONFIG_SIGS` and all other build options are invisible in the input.
- Not checked: keys with `required = "image"` against image signatures, overlays after `#` in `default`, ECDSA signature
  length, U-Boot's own limits, the memory reservation block.
- U-Boot versions between the tags that were read, and vendor forks, may behave differently.
- The author read GPL sources. A reviewer should compare the structure of `src/inspect.rs` with `boot/image-fit-sig.c`.
- The sources of `device_tree_blob` and `deforest` were not read. NIST SP 800-131A Rev. 3 was found only as a draft.
- RAM and work figures are estimates by hand.

## Registry record

```json
{"id":"fit-image-inspect","priority":"P2","decision":"CREATE","evidence":["https://crates.io/crates/fitimage","https://crates.io/crates/dtoolkit","https://crates.io/crates/fdt-raw","https://crates.io/crates/fdt-rs","https://github.com/open-source-firmware/flat-image-tree","https://nvd.nist.gov/vuln/detail/CVE-2026-46728"],"gap":"No crate found that reports which parts of a U-Boot FIT image are signed and whether U-Boot requires a signature.","target":"PORTABLE_NO_STD","license_review":"DONE","owner":"agent-51","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-fit-image-inspect","dependencies":[{"name":"proptest","version":"1","license":"MIT OR Apache-2.0","optional":"dev"},{"name":"libfuzzer-sys","version":"0.4","license":"(MIT OR Apache-2.0) AND NCSA","optional":"fuzz"}],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":28,"tests":"23 unit, 52 integration, 4 property tests, 1 fuzz target; not run"}
```
