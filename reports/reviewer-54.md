# reviewer-54 — fit-image-inspect

Date: 2026-12-23. Method: reading and calculation by hand. No cargo, rustc, rustfmt, tests, examples or repository
scripts were run; no state-changing git commands. Text edits were made with inline `python3` replacements that ran no
repository code. Public U-Boot, libfdt, FIT specification and NVD files were downloaded to the session scratchpad for
reading. The compile statement is an **estimate**.

| Package | Compile errors | Logic errors fixed | Compiles (estimate) |
|---|---|---|---|
| embedded-sec-fit-image-inspect | 0 found | 3 | high |

## Fixed

1. `src/inspect.rs`, `coverage`: every look at `hashed-nodes` walks the properties of the signature node, but only the
   length of the list was paid for. 1000 properties in front of the list and 2000 references took about 4,000,000
   unpaid steps with a report that said "complete". Now paid.
2. `src/inspect.rs`, `configurations`: for every signature, `sign_images` and `coverage` walked the properties of the root
   and of the configuration without paying, also after the budget had run out. Now paid before both.
3. `src/finding.rs`, `FITI-028`: Medium, now High. For a list such as `kernel\0x`, `fdt_stringlist_count` fails, so `mkimage`
   and U-Boot since 2026.04 leave the image out of the signed nodes, but `fdt_stringlist_get` still returns `kernel`, and U-Boot
   can boot it. The crate skips the coverage check for such a list, and the release check stops only at High.
   `src/text.rs` said that libfdt refuses the whole list; corrected.
4. `README.md`, release check: `fit_check_sign` was named without arguments. Without `-k`, or without a required key, it
   reports success without checking a signature; without `-c` it checks the default configuration only.
5. `README.md`: two ways around the configuration signature were not named: `bootm <address>:<image>`, and the environment
   variable `verify`. SPL has its own option, `CONFIG_SPL_FIT_SIGNATURE`.
6. `README.md`, differences: damaged reference lists, `cipher-1`, a missing `rsa,exponent`, other RSA lengths, `kernel@1`
   next to `kernel@2`, ECDSA and FITI-060. `FITI-058` said "lengths contradict"; only `rsa,num-bits` and `algo` are compared.
7. `docs/design.md`: estimate for the budget (now about 400,000 units for n = 50). Specification: severity of FITI-028 and
   three facts with their sources.

Tests added: `every_look_at_a_long_signature_node_is_paid_for`, `a_reference_list_with_a_damaged_end_is_serious`
(`tests/findings.rs`). Fix 2 has no test of its own, because the result differs only in run time.

## Checked without a finding

- `src/tree.rs` against libfdt: header limits, tokens, alignment, cut at the defect, names in the strings block, first match,
  unit addresses, late properties. Every token moves the offset forward, so all iterators end. One difference without
  effect: libfdt also refuses a total size of exactly `i32::MAX`.
- Work outside the budget: `default_configuration`, `image_hashes`, `signing_scheme`, `is_complete` and
  `Key::is_complete` are linear in the input.
- `impl Iterator + 'a`: the closures capture nothing from `&self`. The table has 61 kinds, and `kind as usize` runs from 0 to 60.
- Signed FIT with kernel, device tree and ramdisk from `mkimage` up to 2026.10 without `sign-images`, key required for
  `conf`: FITI-041 and FITI-042 for the ramdisk, FITI-061. With 2027.01-rc5, or without the ramdisk: only FITI-061. `hashed-strings`
  holds the size before signing, which is enough for FITI-046. External data adds FITI-015.
- Unsigned FIT: FITI-030, and FITI-051 with a control tree without keys, or FITI-047 without a control tree.
- Image signatures in a signed configuration, a signature without `hashed-nodes`, one weak signature of several, a damaged
  control tree: each gives a finding. A required key that is unusable makes U-Boot refuse the image (Medium).
- CVE-2021-27138 (before 2021.04-rc2) and CVE-2026-46728 (before 2026.04) agree with NVD and with the commits. The dm-verity
  node is absent in v2026.07 and present in v2026.10. `sign-images` is ignored from 2027.01-rc1.
- The expected findings of every test were derived again from `tests/common/mod.rs`.

## Is `src/` a translation of U-Boot?

My judgement: **no**. I compared it with `boot/image-fit-sig.c` (v2025.10 to v2027.01-rc5) and `boot/image-fit.c`.
U-Boot builds a list of paths and regions, calls a verifier and returns at the first error. The crate builds no regions,
verifies nothing, compares an existing list with the references, and goes on after every defect. Functions, names, control
flow, data structures and comments differ. What is the same is the order root, configuration, image, hash and the four names
of excluded properties; both follow from the format. This is a technical opinion, not legal advice.

## Open

- A unit of work can cost more than it says: reading a property name takes up to 256 bytes but counts as one token. The
  factor is constant.
- An RSA length that U-Boot does not know (for example `rsa8192`) gives no finding if key and signature agree. U-Boot refuses it.
- The length of `rsa,modulus` and the curve of an ECDSA key are not compared with `algo`.
- FITI-060 can be a false alarm for ECDSA, for example `secp521r1` against `ecdsa521`.
- FITI-028 is also High for an empty property, which U-Boot reads as an empty list.
- Keys with `required = "image"` against image signatures, and overlays after `#`, are not checked (documented).
- Not opened again: NIST SP 800-131A Rev. 2, RFC 6151, the crates in the evidence of gap, U-Boot tags between those read.
- `reports/agent-51.md` counts 52 integration tests. There are now 54, plus 4 properties. That report, the task file and the
  registry were not changed.
