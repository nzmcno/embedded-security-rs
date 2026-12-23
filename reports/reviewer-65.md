# reviewer-65: embedded-sec-avb-vbmeta-inspect

Date: 2026-12-23. Static review by reading. No cargo, rustc, tests or project scripts were run, no git state was changed.
The author's report is `reports/agent-63.md`.

## Fixed (3 errors in the code, 1 group in the documents)

1. `src/cmdline.rs`, `is_zero`: every row of digits other than zeros counted as "on". `enforcing=08` is not a number for the
   kernel (a leading 0 means octal), nor is one that overflows. The default stays, which is permissive for `enforcing`. No
   finding before, now `AVB-CMDLINE-VALUE-UNCLEAR`. Values above 32 bits are unclear too, since the kernel may be a 32-bit one.
   Tests: `selinux_values`, `command_lines`.
2. `src/cmdline.rs`, `judge_word`: the dm-verity options were compared with regard to case. `Ignore_Corruption` gave only
   `AVB-CMDLINE-OTHER` (Info). Basis: general knowledge of the kernel, not confirmed by its documentation; marked as such.
   Tests: `verity_options_inside_quotes_and_tables`, `command_lines`.
3. `src/assess.rs`, `hashtree`: `AVB-HASHTREE-NOT-STORED` for an image of at most one data block. avbtool
   (`calc_hash_level_offsets`) makes no tree there, and nothing is missing. Test: `hashtree_descriptors`.
4. Documents:
   - specification: the basis of the command line rules was "policy"; now with sources, and with what is only general knowledge.
     libavb checks only the NUL behind the key of a property, not the one behind the value.
   - README: steps that are final were missing (a very high rollback index, locking a device whose image is refused, the first
     start with a persistent digest). Limits added: `enforcing=` on Android, unclosed quotes, parameters that are not judged.
   - `docs/validation.md` said that images from avbtool never give `VERSION-UNDERSTATED`. `make_vbmeta_image` of AVB 1.4
     does not raise the version for ML-DSA, so they do.

No finding code was added, renamed or moved to another severity.

## Checked without a defect

- Compile errors by reading, both configurations: lifetimes, `const fn` at 1.81, slices of arrays in `tests/common/mod.rs`,
  the `findings!` macro, `Finding as usize`, matches under `cfg`, unused items, `no_std`.
- libavb and avbtool at `d0168f0691745c7e74c1c2ac6d644feb2f23a63c`: header, footer, five descriptors, alignment, algorithms with
  ML-DSA, name length, locations, flags, required minor versions, 64 KiB, end of the list, persistent digests.
- Test keys: all five digests computed again and equal; the method in `docs/design.md` hashes the right bytes.
- Redaction: `Debug`, `Display`, errors and findings hold only numbers, offsets and lengths, by reading.
- Licence files are equal to those of the repository.

## Open

1. A quote that is not closed in one command line descriptor swallows later parameters, also those of the bootloader. Documented
   as a limit; a finding of its own would be better.
2. That dm-verity ignores the case of its options needs a check on a running kernel.
3. AVB's README lists `check_at_most_once` under 1.2, avbtool requires only 1.1. The crate follows avbtool.
4. `dm_verity.require_signatures`, `systemd.verity`, `module.sig_enforce` and the mitigations are not judged here, but some are in
   `uboot-env-audit`. `init=` with another program is Info here and Low there; a rollback counter of 0 is Medium here and Low in
   `mcuboot-inspect`. No error, but the crates could agree.
5. `enforcing=0` is High although Android's `init` overrides it. Kept, because other systems do not.
6. ML-DSA test keys are not in the table; they give `AVB-TEST-KEY-NOT-CHECKED`.
7. No test runs `AVB-TEST-KEY` from end to end (known to the author).
8. Not checked: images made by avbtool, source code of Linux and U-Boot (GPL), the search on crates.io, licences of dependencies.

## Note on the scratch folder

My first download overwrote `LICENSE`, `README.md` and `avbtool.py` in `scratchpad/avb/`, which belongs to an earlier agent. I
loaded them again from the commit that the other files there have. There was no copy to compare with. Nothing in the repository
was affected.

## Confidence

That the crate compiles: high, with and without `sha2`. This is an estimate from reading, not a compilation result.
